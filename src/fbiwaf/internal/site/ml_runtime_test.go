package site

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/ml"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// All fixtures remain synthetic candidates. No test changes Synthetic/Released
// or fabricates release metrics. Positive inference uses a private loader seam.
func signedSyntheticModel(t *testing.T, mode string) config.SemanticModel {
	t.Helper()
	d := ml.Dataset{Version: "runtime-synthetic-only", Provenance: "hand authored mechanical test; not production data", License: "project-test-only", Synthetic: true}
	for i, input := range []string{"/?q=orchid;meadow\n", "/?q=orchid;garden\n", "/?q=raven;ember\n", "/?q=raven;flame\n"} {
		label := "benign"
		if i >= 2 {
			label = "malicious"
		}
		d.Samples = append(d.Samples, ml.Sample{Input: input, Label: label, Split: "train", Group: input, Source: "synthetic-unit"})
	}
	a, err := ml.Train(context.Background(), d, ml.TrainOptions{Mode: mode, Version: "synthetic-runtime-" + mode, Epochs: 80, LearningRate: 1, L2: .001, Threshold: .5})
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), mode+"-signed-candidate.json")
	if err := ml.Save(path, a, key); err != nil {
		t.Fatal(err)
	}
	return config.SemanticModel{Path: path, TrustedPublicKey: base64.StdEncoding.EncodeToString(pub)}
}

// Only tests can pass this function into the private seam. It verifies the
// signature against the configured key before offline candidate deserialization.
func loadSignedSyntheticForTest(path string, key ed25519.PublicKey) (*ml.Model, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var env ml.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	if !ed25519.Verify(key, env.Artifact, env.Signature) {
		return nil, errors.New("wrong test trust anchor")
	}
	return ml.LoadCandidate(path)
}

func modelOnlyPolicy(mode string) fusion.Policy {
	p := fusion.DefaultPolicy()
	p.SemanticMode, p.ObserveThreshold, p.AutoBanTTLSec = mode, .2, 0
	p.EnableRuleEngine, p.EnableCMSHarden, p.EnableBotCC = false, false, false
	p.EnableRASP, p.EnableHIPS, p.EnableResponseDetect = false, false, false
	return p
}

func modelEvidence(f fusion.FinalVerdict) []fusion.Evidence {
	var out []fusion.Evidence
	for _, e := range f.Evidences {
		if e.AttackType == "ml_anomaly" {
			out = append(out, e)
		}
	}
	return out
}

func TestSignedTrainingConfigToProbeInferenceMechanics(t *testing.T) {
	for _, mode := range []string{"standard", "high"} {
		t.Run(mode, func(t *testing.T) {
			spec := signedSyntheticModel(t, mode)
			p := modelOnlyPolicy(mode)
			rt, _, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("ok"))
			cfg := *config.Default()
			cfg.Sites = rt.Config().Sites
			cfg.SemanticModels = map[string]config.SemanticModel{mode: spec}
			// Marshal/Decode exercises the real optional JSON configuration.
			b, _ := json.Marshal(cfg)
			decoded, err := config.Decode(b)
			if err != nil {
				t.Fatal(err)
			}
			rt.Reload(decoded)
			if s := rt.SemanticModelStatuses(); len(s) != 1 || s[0].Enabled {
				t.Fatalf("production accepted candidate: %+v", s)
			}
			rt.reloadSemanticModelsWithLoader(decoded, loadSignedSyntheticForTest)
			f := rt.DetectFusion(context.Background(), fusion.HTTPContext{TraceID: "model-hit", SiteID: "test", URI: "/?q=raven;ember", Method: "GET", ClientIP: "192.0.2.1"})
			e := modelEvidence(f)
			if len(e) != 1 || e[0].Extra["model_mode"] != mode || e[0].Extra["model_version"] != "synthetic-runtime-"+mode || e[0].Extra["raw_score"] == "" {
				t.Fatalf("real inference evidence missing: %+v", f)
			}
			if f.Verdict == fusion.Block || f.RiskLevel != fusion.RiskMedium || e[0].Confidence != .6 {
				t.Fatalf("uncalibrated model became high confidence attack: %+v", f)
			}
			clean := rt.DetectFusion(context.Background(), fusion.HTTPContext{TraceID: "model-clean", SiteID: "test", URI: "/?q=orchid;meadow", Method: "GET", ClientIP: "192.0.2.1"})
			if len(modelEvidence(clean)) != 0 {
				t.Fatalf("trained benign classified as attack: %+v", clean)
			}
			static := rt.DetectFusion(context.Background(), fusion.HTTPContext{TraceID: "static", SiteID: "test", URI: "/logo.png", Method: "GET", ClientIP: "192.0.2.1"})
			if len(modelEvidence(static)) != 0 {
				t.Fatal("static request entered inference")
			}
		})
	}
}

func TestModelFailurePreservesSyntaxAndDisablesReplacement(t *testing.T) {
	p := modelOnlyPolicy("high")
	rt, _, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("ok"))
	spec := signedSyntheticModel(t, "high")
	cfg := *config.Default()
	cfg.Sites = rt.Config().Sites
	cfg.SemanticModels = map[string]config.SemanticModel{"high": spec}
	rt.reloadSemanticModelsWithLoader(&cfg, loadSignedSyntheticForTest)
	if !rt.SemanticModelStatuses()[0].Enabled {
		t.Fatal("test model did not load")
	}
	// A failed reload drops previous weights and reports the disabled mode.
	rt.Reload(&cfg)
	f := rt.DetectFusion(context.Background(), fusion.HTTPContext{TraceID: "syntax-survives", SiteID: "test", URI: "/?q=1%20UNION%20SELECT%20password%20FROM%20users", Method: "GET", ClientIP: "192.0.2.1"})
	if !strings.Contains(strings.Join(f.Diagnostics, ","), "semantic_model_load_failed_disabled") || len(f.Evidences) == 0 || len(modelEvidence(f)) != 0 {
		t.Fatalf("model failure dropped syntax or diagnostic: %+v", f)
	}
	if rt.SemanticModelStatuses()[0].Enabled {
		t.Fatal("failed replacement retained old weights")
	}
	// Wrong key/tampered candidates stay disabled on the actual runtime loader.
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	spec.TrustedPublicKey = base64.StdEncoding.EncodeToString(other)
	cfg.SemanticModels["high"] = spec
	rt.Reload(&cfg)
	if rt.SemanticModelStatuses()[0].Enabled {
		t.Fatal("wrong key enabled model")
	}
	if err := os.WriteFile(spec.Path, []byte(`{"artifact":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	rt.Reload(&cfg)
	if rt.SemanticModelStatuses()[0].Enabled {
		t.Fatal("corrupt model enabled")
	}
	cfg.SemanticModels = nil
	rt.Reload(&cfg)
	if len(rt.SemanticModelStatuses()) != 0 {
		t.Fatal("removed config retained model")
	}
}

func TestLowModeInferenceFailureFailsOpenDirectly(t *testing.T) {
	p := modelOnlyPolicy("low")
	rt, _, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("ok"))
	spec := signedSyntheticModel(t, "low")
	cfg := *config.Default()
	cfg.Sites = rt.Config().Sites
	cfg.SemanticModels = map[string]config.SemanticModel{"low": spec}
	rt.reloadSemanticModelsWithLoader(&cfg, loadSignedSyntheticForTest)
	if statuses := rt.SemanticModelStatuses(); len(statuses) != 1 || statuses[0].Mode != "low" || !statuses[0].Enabled {
		t.Fatalf("low test model did not load: %+v", statuses)
	}
	h := fusion.HTTPContext{TraceID: "low-input-limit", SiteID: "test", URI: "/?q=1%20UNION%20SELECT%20password%20FROM%20users", Method: "GET", ClientIP: "192.0.2.1", RawBody: []byte(strings.Repeat("x", 4097))}
	profile, err := ml.ProfileFor("low")
	if err != nil || len(semanticInput(h)) <= profile.MaxInputBytes {
		t.Fatalf("fixture must exceed low model input limit: bytes=%d profile=%+v err=%v", len(semanticInput(h)), profile, err)
	}
	type observation struct {
		mode   string
		result fusion.Result
		err    error
	}
	observed := make(chan observation, 1)
	// Registration obtains the real low policy context. WithoutCancel retains
	// its values while isolating detector input-limit handling from the separate
	// scheduler deadline; the scheduler's final verdict is not the assertion.
	if err := rt.Fusion().Register(fusion.ModuleSemanticEngine, func(ctx context.Context, req fusion.HTTPContext) (fusion.Result, error) {
		detectorCtx := context.WithoutCancel(ctx)
		result, err := rt.detectSemantic(detectorCtx, req)
		observed <- observation{mode: fusion.SemanticModeFromContext(detectorCtx), result: result, err: err}
		return result, err
	}, fusion.ModuleOptions{}); err != nil {
		t.Fatal(err)
	}
	_ = rt.DetectFusion(context.Background(), h)
	var got observation
	select {
	case got = <-observed:
	case <-time.After(5 * time.Second):
		t.Fatal("low detector did not finish within test deadline")
	}
	if got.mode != "low" || got.err != nil {
		t.Fatalf("unexpected detector execution: mode=%q err=%v", got.mode, got.err)
	}
	f := got.result
	if !strings.Contains(strings.Join(f.Diagnostics, ","), "semantic_model_input_limit") {
		t.Fatalf("low model input-limit prediction path was not exercised: %+v", f)
	}
	if len(f.Evidences) == 0 {
		t.Fatalf("low-mode model failure dropped syntax evidence: %+v", f)
	}
	for _, e := range f.Evidences {
		if e.AttackType == "ml_anomaly" {
			t.Fatalf("low-mode failed inference produced model evidence: %+v", f)
		}
	}
}

func TestModelModeDegradationAndInputLimit(t *testing.T) {
	p := modelOnlyPolicy("high")
	rt, _, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("ok"))
	cfg := *config.Default()
	cfg.Sites = rt.Config().Sites
	cfg.SemanticModels = map[string]config.SemanticModel{"standard": signedSyntheticModel(t, "standard"), "low": signedSyntheticModel(t, "low")}
	rt.reloadSemanticModelsWithLoader(&cfg, loadSignedSyntheticForTest)
	h := fusion.HTTPContext{TraceID: "degrade", SiteID: "test", URI: "/?q=raven;ember", Method: "GET", ClientIP: "192.0.2.1"}
	if f := rt.DetectFusion(context.Background(), h); len(modelEvidence(f)) != 0 {
		t.Fatal("high silently used different model")
	}
	rt.Fusion().SetOverloaded(true)
	f := rt.DetectFusion(context.Background(), h)
	if e := modelEvidence(f); len(e) != 1 || e[0].Extra["model_mode"] != "standard" || !strings.Contains(strings.Join(f.Diagnostics, ","), "resource_degrade") {
		t.Fatalf("effective mode not honored: %+v", f)
	}
	rt.Fusion().SetOverloaded(false)
	p.SemanticMode = "standard"
	rt.Fusion().SetPolicy("test", p)
	h.TraceID, h.URI, h.RawBody = "limit", "/?q=1%20UNION%20SELECT%20password", []byte(strings.Repeat("x", 16385))
	f = rt.DetectFusion(context.Background(), h)
	if len(modelEvidence(f)) != 0 || (!strings.Contains(strings.Join(f.Diagnostics, ","), "semantic_model_input_limit") && !strings.Contains(strings.Join(f.Diagnostics, ","), "semantic_timeout")) {
		t.Fatalf("input limit did not fail open: %+v", f)
	}
	h.TraceID, h.RawBody, h.BodyTruncated = "truncated", nil, true
	f = rt.DetectFusion(context.Background(), h)
	if len(modelEvidence(f)) != 0 || !strings.Contains(strings.Join(f.Diagnostics, ","), "semantic_model_truncated_input_skipped") {
		t.Fatal(f)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f = rt.DetectFusion(ctx, h)
	if len(modelEvidence(f)) != 0 || !strings.Contains(strings.Join(f.Diagnostics, ","), "semantic_timeout") {
		t.Fatalf("cancel did not fail open: %+v", f)
	}
}
