package site

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/ml"
	"fbiwaf/internal/semantic"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type semanticModelRuntime struct {
	mu    sync.RWMutex
	modes map[string]semanticModelState
}
type semanticModelState struct {
	model  *ml.Model
	status SemanticModelStatus
}

// SemanticModelStatus reports availability without exposing model paths or keys.
type SemanticModelStatus struct {
	Mode       string `json:"mode"`
	Version    string `json:"version,omitempty"`
	Enabled    bool   `json:"enabled"`
	Diagnostic string `json:"diagnostic,omitempty"`
}

func (r *Runtime) SemanticModelStatuses() []SemanticModelStatus {
	r.semanticModels.mu.RLock()
	defer r.semanticModels.mu.RUnlock()
	out := make([]SemanticModelStatus, 0, len(r.semanticModels.modes))
	for _, mode := range []string{"low", "standard", "high"} {
		if s, ok := r.semanticModels.modes[mode]; ok {
			out = append(out, s.status)
		}
	}
	return out
}

func (r *Runtime) reloadSemanticModels(cfg *config.Config) {
	r.reloadSemanticModelsWithLoader(cfg, ml.LoadTrusted)
}

// The loader seam is private and used only by tests to exercise a trained
// synthetic candidate. The production entry point always calls LoadTrusted.
func (r *Runtime) reloadSemanticModelsWithLoader(cfg *config.Config, load func(string, ed25519.PublicKey) (*ml.Model, error)) {
	next := make(map[string]semanticModelState, len(cfg.SemanticModels))
	for mode, spec := range cfg.SemanticModels {
		s := semanticModelState{status: SemanticModelStatus{Mode: mode}}
		if config.ValidateSemanticModels(map[string]config.SemanticModel{mode: spec}) != nil {
			s.status.Diagnostic = "semantic_model_config_invalid"
		} else {
			key, _ := spec.PublicKey()
			model, err := load(spec.Path, key)
			if err != nil || model == nil {
				s.status.Diagnostic = "semantic_model_load_failed_disabled"
			} else if model.Meta().Mode != mode {
				s.status.Diagnostic = "semantic_model_mode_mismatch_disabled"
			} else {
				s.model, s.status.Enabled, s.status.Version = model, true, model.Meta().Version
			}
		}
		next[mode] = s
	}
	// Failed replacements explicitly disable that mode; old weights are never
	// silently retained under a changed trust anchor. Removal also disables it.
	r.semanticModels.mu.Lock()
	r.semanticModels.modes = next
	r.semanticModels.mu.Unlock()
}

func semanticInput(h fusion.HTTPContext) string {
	return ml.RequestInput(h.URI, h.DecodedParams, h.RawBody)
}

func (r *Runtime) detectSemantic(ctx context.Context, h fusion.HTTPContext) (fusion.Result, error) {
	text := semanticInput(h)
	out := fusion.Result{TraceID: h.TraceID, Source: fusion.ModuleSemanticEngine, Verdict: fusion.Allow, Status: fusion.ModuleSuccess, RiskLevel: fusion.RiskInfo, Confidence: 1}
	if h.BodyTruncated {
		out.Status = fusion.ModuleUnknown
		out.Diagnostics = append(out.Diagnostics, "semantic_truncated_input")
	}
	mode := fusion.SemanticModeFromContext(ctx)
	if mode == "" {
		mode = "standard"
	}
	r.semanticModels.mu.RLock()
	s, configured := r.semanticModels.modes[mode]
	r.semanticModels.mu.RUnlock()
	if configured && s.status.Diagnostic != "" {
		out.Diagnostics = append(out.Diagnostics, s.status.Diagnostic)
	}
	// Cheap gate keeps ordinary static requests out of deep parsing/inference.
	if !strings.ContainsAny(text, "'\"<>{}();|$\\") && !strings.Contains(strings.ToLower(text), "select") && !strings.Contains(text, "../") {
		return out, nil
	}
	hdr := http.Header{}
	for k, v := range h.Headers {
		hdr.Set(k, v)
	}
	for _, f := range semantic.AnalyzeText(text, hdr) {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		if f.Score < 4 {
			continue
		}
		c := .8
		if f.Score >= 5 {
			c = .92
		}
		if f.Score >= 8 {
			c = .95
		}
		out.Verdict, out.RiskLevel = fusion.Observe, fusion.RiskHigh
		out.Score = max(out.Score, normalizedFindingScore(f.Score))
		if len(out.Evidences) == 0 {
			out.Confidence = 0
		}
		if c > out.Confidence {
			out.Confidence = c
		}
		out.Evidences = append(out.Evidences, fusion.Evidence{Source: fusion.ModuleSemanticEngine, AttackType: f.Type, Confidence: c, Reason: f.Msg, PayloadSnippet: f.Evidence})
	}
	if s.model == nil {
		return out, nil
	}
	if h.BodyTruncated {
		out.Status = fusion.ModuleUnknown
		out.Diagnostics = append(out.Diagnostics, "semantic_model_truncated_input_skipped")
		return out, nil
	}
	// Keep inference inside the scheduler's per-mode deadline. This margin lets
	// us return already collected syntax evidence with a diagnostic rather than
	// having the scheduler time out and discard the entire semantic result.
	modelBudget := map[string]time.Duration{"low": 1 * time.Millisecond, "standard": 6 * time.Millisecond, "high": 20 * time.Millisecond}[mode]
	if modelBudget == 0 {
		modelBudget = 6 * time.Millisecond
	}
	modelCtx, cancel := context.WithTimeout(ctx, modelBudget)
	defer cancel()
	p, err := s.model.Predict(modelCtx, text)
	if err != nil {
		d := "semantic_model_inference_failed"
		if errors.Is(err, ml.ErrInputLimit) {
			d = "semantic_model_input_limit"
		}
		if errors.Is(err, ml.ErrBudget) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			d = "semantic_model_timeout"
		}
		out.Diagnostics = append(out.Diagnostics, d)
		out.Status = fusion.ModuleError
		if d == "semantic_model_timeout" {
			out.Status = fusion.ModuleTimeout
		}
		return out, nil
	}
	if p.Malicious {
		// The sigmoid is uncalibrated. A medium-risk generic model signal cannot
		// trigger the high-risk single-module override or invent an RCE subtype.
		const contribution = .60
		out.Score = max(out.Score, contribution)
		if len(out.Evidences) == 0 {
			out.Confidence = 0
		}
		out.Verdict = fusion.Observe
		if out.RiskLevel < fusion.RiskMedium {
			out.RiskLevel = fusion.RiskMedium
		}
		if out.Confidence < contribution {
			out.Confidence = contribution
		}
		out.Evidences = append(out.Evidences, fusion.Evidence{Source: fusion.ModuleSemanticEngine, AttackType: "ml_anomaly", Confidence: contribution, Reason: "trusted signed classifier exceeded its release threshold; uncalibrated model signal", Extra: map[string]string{"model_version": p.ModelVersion, "model_mode": p.Mode, "raw_score": strconv.FormatFloat(p.Confidence, 'g', 8, 64), "input_bytes": strconv.Itoa(p.InputBytes)}})
	}
	return out, nil
}
