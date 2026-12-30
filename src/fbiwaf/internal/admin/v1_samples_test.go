package admin

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fbiwaf/internal/fusion"
	"fbiwaf/internal/ml"
)

func TestV1FeedbackArchiveExportAndAuth(t *testing.T) {
	s, rt := newV1Test(t)
	rt.center.Close()
	dir := t.TempDir()
	rt.center = fusion.NewCenter(fusion.Options{FeedbackDir: dir})
	t.Cleanup(rt.center.Close)
	p := fusion.DefaultPolicy()
	rt.center.SetPolicy("demo", p)
	token := rt.cfg.Admin.APIToken
	assertEnvelope(t, requestV1(s, "GET", "/api/v1/samples", "", "", nil), 401)
	// Actual analyst FP path creates a private sample + exact allow, then API
	// missed-attack ingress adds a held-out regression sample.
	req := fusion.HTTPContext{SiteID: "demo", TraceID: "normal", URI: "/search?q=hello", Headers: map[string]string{"Authorization": "private-token"}}
	rt.center.RecordResponse(req, []fusion.Evidence{{Source: fusion.ModuleResponseScan, AttackType: "test", Confidence: .8}}, "")
	id := rt.center.Alerts()[0].ID
	assertEnvelope(t, requestV1(s, "PUT", "/api/v1/alerts/"+id, `{"status":"false_positive","note":"analyst reviewed"}`, token, nil), 200)
	body := `{"context":{"site_id":"demo","trace_id":"missed-1","uri":"/search?q=union+select"},"attack_type":"SQLI","origin":"controlled-exercise"}`
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/samples", body, token, nil), 200)
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/samples", body, token, nil), 200)
	w := requestV1(s, "GET", "/api/v1/samples", "", token, nil)
	assertEnvelope(t, w, 200)
	if strings.Contains(w.Body.String(), "private-token") {
		t.Fatal("sample credentials exposed")
	}
	if len(rt.center.Samples()) != 2 {
		t.Fatal("duplicate created sample")
	}
	w = requestV1(s, "POST", "/api/v1/samples/export", `{"version":"feedback-v1","provenance":"local exercise","license":"internal","synthetic":true}`, token, nil)
	assertEnvelope(t, w, 200)
	var envelope struct {
		Data struct {
			Dataset ml.Dataset `json:"dataset"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	d := envelope.Data.Dataset
	if err := ml.ValidateDataset(d); err != nil {
		t.Fatal(err)
	}
	if d.Samples[0].Label != "benign" || d.Samples[1].Split != "regression" {
		t.Fatal(d)
	}
	raw, _ := json.Marshal(d)
	path := filepath.Join(t.TempDir(), "feedback.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ml.ReadDataset(path); err != nil {
		t.Fatal(err)
	}
	rt.center.Close()
	rt.center = fusion.NewCenter(fusion.Options{FeedbackDir: dir})
	t.Cleanup(rt.center.Close)
	if len(rt.center.Samples()) != 2 {
		t.Fatal("API archive failed restart")
	}
	got := rt.center.DetectWithPolicy(context.Background(), req, p, nil)
	if got.BlockReason != "temporary sample allow rule" {
		t.Fatal("API allow failed restart", got)
	}
}

func TestV1SamplesRejectUntrustedLabelsAndBadInput(t *testing.T) {
	s, rt := newV1Test(t)
	token := rt.cfg.Admin.APIToken
	for _, body := range []string{
		`{"context":{"site_id":"missing","trace_id":"t"},"attack_type":"SQLI","origin":"test"}`,
		`{"context":{"site_id":"demo","trace_id":"t"},"attack_type":"SQLI","origin":"test","label":"benign"}`,
		`{"context":{"site_id":"demo","trace_id":"t"},"attack_type":"","origin":"test"}`,
	} {
		w := requestV1(s, "POST", "/api/v1/samples", body, token, nil)
		if w.Code != 400 && w.Code != 404 {
			t.Fatalf("bad input accepted %s", w.Body.String())
		}
	}
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/samples/export", `{"version":"v1","provenance":"local","license":"internal"}`, token, nil), 400)
	assertEnvelope(t, requestV1(s, "POST", "/api/v1/samples/export", `{"version":"v1","provenance":"local","license":"internal","synthetic":true}`, token, nil), 409)
}
