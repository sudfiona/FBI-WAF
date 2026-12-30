package site

import (
	"context"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/ml"
	"path/filepath"
	"testing"
)

func TestFeedbackExportMatchesRuntimeModelInput(t *testing.T) {
	c := fusion.NewCenter(fusion.Options{FeedbackDir: t.TempDir()})
	defer c.Close()
	// Canonical, non-secret bodies isolate serialization from intentional
	// privacy redaction. Repeated form values already have the retained view's
	// aggregation, so their order must survive export and runtime serialization.
	requests := []fusion.HTTPContext{
		{SiteID: "test", TraceID: "json", URI: "/search?q=hello", Headers: map[string]string{"Content-Type": "application/json"}, RawBody: []byte(`{"message":"hi"}`), DecodedParams: map[string]string{"q": "hello", "message": "hi"}},
		{SiteID: "test", TraceID: "form", URI: "/submit", Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, RawBody: []byte("tag=z&tag=a"), DecodedParams: map[string]string{"tag": "z, a"}},
		{SiteID: "test", TraceID: "unicode", URI: "/search?q=%E4%B8%AD%E6%96%87", DecodedParams: map[string]string{"q": "中文"}},
	}
	for i, req := range requests {
		label, attack, split := "malicious", "test", "train"
		if i == 0 {
			label, attack = "benign", ""
		}
		if i == 2 {
			split = "test"
		}
		if _, err := c.AddSample(req, label, attack, "synthetic-test", split); err != nil {
			t.Fatal(err)
		}
	}
	d, err := c.ExportFeedback("canonical-test", "synthetic serialization regression", "test-only", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Samples) != len(requests) || d.Samples[2].Split != "regression" {
		t.Fatalf("unexpected exported partitions: %+v", d)
	}
	for i, req := range requests {
		if got, want := d.Samples[i].Input, semanticInput(req); got != want {
			t.Fatalf("%s: export/runtime model input differs:\nexport %q\nruntime %q", req.TraceID, got, want)
		}
	}
	// Exercise the actual training and prediction consumers, rather than only
	// replacing a hardcoded export expectation with the new format.
	a, err := ml.Train(context.Background(), d, ml.TrainOptions{Mode: "high", Version: "canonical-test", Epochs: 2, LearningRate: 1, L2: .001, Threshold: .5})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "candidate.json")
	if err := ml.Save(path, a, nil); err != nil {
		t.Fatal(err)
	}
	m, err := ml.LoadCandidate(path)
	if err != nil {
		t.Fatal(err)
	}
	for i, req := range requests {
		exported, err := m.Predict(context.Background(), d.Samples[i].Input)
		if err != nil {
			t.Fatal(err)
		}
		runtime, err := m.Predict(context.Background(), semanticInput(req))
		if err != nil {
			t.Fatal(err)
		}
		if exported.Confidence != runtime.Confidence || exported.InputBytes != runtime.InputBytes || exported.Malicious != runtime.Malicious {
			t.Fatalf("%s: export/runtime prediction differs: %+v / %+v", req.TraceID, exported, runtime)
		}
	}
}
