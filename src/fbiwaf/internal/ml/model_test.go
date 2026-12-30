package ml

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// This small fixture is synthetic and tests mechanics, not WAF efficacy.
func syntheticDataset() Dataset {
	d := Dataset{Version: "synthetic-unit-v1", Provenance: "hand-authored unit test fixture; no production data", License: "project-test-only", Synthetic: true}
	d.Samples = []Sample{
		{Input: "hello garden flowers", Label: "benign", Split: "train", Group: "b1", Source: "synthetic"},
		{Input: "hello garden roses", Label: "benign", Split: "train", Group: "b2", Source: "synthetic"},
		{Input: "union select password --", Label: "malicious", Split: "train", Group: "a1", Source: "synthetic"},
		{Input: "union select secret --", Label: "malicious", Split: "train", Group: "a2", Source: "synthetic"},
		{Input: "hello garden tulips", Label: "benign", Split: "eval", Group: "b3", Source: "synthetic"},
		{Input: "union select token --", Label: "malicious", Split: "eval", Group: "a3", Source: "synthetic"},
		{Input: "union select credentials --", Label: "malicious", Split: "regression", Group: "a4", Source: "synthetic"},
	}
	return d
}
func trainFixture(t *testing.T, mode string) Artifact {
	t.Helper()
	a, e := Train(context.Background(), syntheticDataset(), TrainOptions{mode, "unit-v1", 60, 1, .001, .5})
	if e != nil {
		t.Fatal(e)
	}
	return a
}

func TestTrainingLearnsAndReproduces(t *testing.T) {
	a := trainFixture(t, "low")
	b := trainFixture(t, "low")
	if !reflect.DeepEqual(a, b) {
		t.Fatal("training is nondeterministic")
	}
	m := &Model{a}
	attack, e := m.Predict(context.Background(), "union select password --")
	if e != nil {
		t.Fatal(e)
	}
	benign, e := m.Predict(context.Background(), "hello garden flowers")
	if e != nil {
		t.Fatal(e)
	}
	if attack.Confidence <= .5 || benign.Confidence >= .5 {
		t.Fatalf("did not learn: attack=%g benign=%g", attack.Confidence, benign.Confidence)
	}
	r, e := Evaluate(context.Background(), m, syntheticDataset())
	if e != nil {
		t.Fatal(e)
	}
	if r.TP+r.FN != 1 || r.TN+r.FP != 1 || r.RegressionCount != 1 {
		t.Fatal(r)
	}
	if e := CheckGates(r, Gates{.98, .98, .005, 1000, 200, 20, 3000000}); e == nil {
		t.Fatal("synthetic report released")
	}
}
func TestLeakageAndLabels(t *testing.T) {
	for _, kind := range []string{"duplicate", "group", "boundary", "regression"} {
		t.Run(kind, func(t *testing.T) {
			d := syntheticDataset()
			switch kind {
			case "duplicate":
				d.Samples[4].Input = " HELLO  GARDEN flowers "
			case "group":
				d.Samples[4].Group = "b1"
			case "boundary":
				d.Samples[4].Label = "boundary"
			case "regression":
				d.Samples[6].Label = "benign"
			}
			if ValidateDataset(d) == nil {
				t.Fatal("accepted invalid data")
			}
		})
	}
	a := trainFixture(t, "low")
	d := syntheticDataset()
	d.Samples = d.Samples[4:]
	d.Samples[0].Input = "hello garden flowers"
	d.Samples[0].Group = "new-id"
	if _, e := Evaluate(context.Background(), &Model{a}, d); e == nil {
		t.Fatal("external eval leaked train sample")
	}
}
func TestBoundsAndCancellation(t *testing.T) {
	for _, mode := range []string{"low", "standard", "high"} {
		t.Run(mode, func(t *testing.T) {
			a := trainFixture(t, mode)
			m := &Model{a}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if _, e := m.Predict(ctx, "abc"); !errors.Is(e, context.Canceled) {
				t.Fatal(e)
			}
			if _, e := m.Predict(context.Background(), strings.Repeat("x", a.Profile.MaxInputBytes+1)); !errors.Is(e, ErrInputLimit) {
				t.Fatal(e)
			}
		})
	}
}
func TestArtifactValidationAndTrust(t *testing.T) {
	a := trainFixture(t, "low")
	dir := t.TempDir()
	candidate := filepath.Join(dir, "candidate.json")
	if e := Save(candidate, a, nil); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadCandidate(candidate); e != nil {
		t.Fatal(e)
	}
	if _, e := Load(candidate); e == nil {
		t.Fatal("runtime accepted candidate")
	}
	if e := Save(candidate, a, nil); e == nil {
		t.Fatal("overwrote existing artifact")
	}
	raw, e := os.ReadFile(candidate)
	if e != nil {
		t.Fatal(e)
	}
	var env Envelope
	if e = json.Unmarshal(raw, &env); e != nil {
		t.Fatal(e)
	}
	env.SHA256 = strings.Repeat("0", 64)
	bad, _ := json.Marshal(env)
	badPath := filepath.Join(dir, "bad.json")
	if e = os.WriteFile(badPath, bad, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = LoadCandidate(badPath); e == nil {
		t.Fatal("accepted corrupt artifact")
	}
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	signed := filepath.Join(dir, "signed-candidate.json")
	if e = Save(signed, a, key); e != nil {
		t.Fatal(e)
	}
	if _, e = load(signed, pub, false); e != nil {
		t.Fatal(e)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, e = load(signed, other, false); e == nil {
		t.Fatal("accepted wrong pinned key")
	}
	a.Weights = a.Weights[:3]
	if e = Save(filepath.Join(dir, "dimensions.json"), a, nil); e == nil {
		t.Fatal("accepted invalid dimensions")
	}
}
func TestReleaseCannotPromoteWithoutMeasuredGates(t *testing.T) {
	a := trainFixture(t, "low")
	a.Meta.Synthetic = false
	d := syntheticDataset()
	d.Synthetic = false
	g, _ := DefaultGates("low")
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	path := filepath.Join(t.TempDir(), "release.json")
	if _, e := Release(context.Background(), &Model{a}, d, g, path, key); e == nil {
		t.Fatal("insufficient evaluation released")
	}
	if _, e := os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("failed release wrote artifact")
	}
	g.MinBenign = 1
	if e := CheckGates(Report{}, g); e == nil {
		t.Fatal("weak gates accepted")
	}
}
func BenchmarkPredict(b *testing.B) {
	p, _ := ProfileFor("low")
	m := &Model{Artifact{Profile: p, Weights: make([]float64, p.Dimensions), Threshold: .5}}
	ctx := context.Background()
	input := strings.Repeat("id=1 union select example ", 32)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, e := m.Predict(ctx, input); e != nil {
			b.Fatal(e)
		}
	}
}
