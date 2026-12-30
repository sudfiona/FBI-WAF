package ml

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"
)

type Sample struct {
	Input  string `json:"input"`
	Label  string `json:"label"` // benign, malicious; boundary must be adjudicated
	Split  string `json:"split"` // train, eval, regression
	Group  string `json:"group"` // original request / attack family variant lineage
	Source string `json:"source"`
}
type Dataset struct {
	Version    string   `json:"version"`
	Provenance string   `json:"provenance"`
	License    string   `json:"license"`
	Synthetic  bool     `json:"synthetic"`
	Samples    []Sample `json:"samples"`
}

// Fingerprint normalizes ASCII case and whitespace only. Group IDs additionally
// prevent known lineage leakage; this does not prove semantic independence.
func Fingerprint(input string) string {
	b := []byte(input)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	h := sha256.Sum256([]byte(strings.Join(strings.Fields(string(b)), " ")))
	return hex.EncodeToString(h[:])
}
func digestDataset(d Dataset) string {
	b, _ := json.Marshal(d)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func ReadDataset(path string) (Dataset, error) {
	f, e := os.Open(path)
	if e != nil {
		return Dataset{}, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 64<<20+1))
	if e != nil {
		return Dataset{}, e
	}
	if len(b) > 64<<20 {
		return Dataset{}, errors.New("dataset exceeds 64 MiB limit")
	}
	var d Dataset
	e = decodeStrict(b, &d)
	if e != nil {
		return d, e
	}
	return d, ValidateDataset(d)
}
func ValidateDataset(d Dataset) error {
	if d.Version == "" || d.Provenance == "" || d.License == "" || len(d.Samples) < 2 || len(d.Samples) > 100000 {
		return errors.New("dataset version, provenance, license and 2..100000 samples required")
	}
	seen := map[string]bool{}
	groups := map[string]string{}
	for i, s := range d.Samples {
		if s.Label != "benign" && s.Label != "malicious" {
			return fmt.Errorf("sample %d: label must be adjudicated benign/malicious", i)
		}
		if s.Split != "train" && s.Split != "eval" && s.Split != "regression" {
			return fmt.Errorf("sample %d: invalid explicit split", i)
		}
		if strings.TrimSpace(s.Input) == "" || len(s.Input) > 65536 || s.Group == "" || s.Source == "" {
			return fmt.Errorf("sample %d: input/group/source required or input too large", i)
		}
		if s.Split == "regression" && s.Label != "malicious" {
			return errors.New("regression partition is held-out malicious only")
		}
		fp := Fingerprint(s.Input)
		if seen[fp] {
			return fmt.Errorf("sample %d: duplicate normalized fingerprint (possible leakage)", i)
		}
		seen[fp] = true
		if split, ok := groups[s.Group]; ok && split != s.Split {
			return fmt.Errorf("sample %d: lineage group crosses partitions", i)
		}
		groups[s.Group] = s.Split
	}
	return nil
}

type TrainOptions struct {
	Mode, Version               string
	Epochs                      int
	LearningRate, L2, Threshold float64
}

func Train(ctx context.Context, d Dataset, o TrainOptions) (Artifact, error) {
	if e := ValidateDataset(d); e != nil {
		return Artifact{}, e
	}
	p, e := ProfileFor(o.Mode)
	if e != nil {
		return Artifact{}, e
	}
	a := Artifact{Schema: SchemaVersion, Profile: p, Threshold: o.Threshold, Weights: make([]float64, p.Dimensions), Meta: ModelMeta{Version: o.Version, Mode: o.Mode, Algorithm: "ascii-byte-ngram-2-4-fnv1a-binary-l2-logistic-v1", DatasetSHA256: digestDataset(d), DatasetVersion: d.Version, DatasetProvenance: d.Provenance, DatasetLicense: d.License, Synthetic: d.Synthetic, Epochs: o.Epochs, LearningRate: o.LearningRate, L2: o.L2, Environment: runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH}}
	var train []Sample
	for _, s := range d.Samples {
		if s.Split == "train" {
			train = append(train, s)
		}
	}
	sort.Slice(train, func(i, j int) bool { return Fingerprint(train[i].Input) < Fingerprint(train[j].Input) })
	labels := map[string]int{}
	groups := map[string]bool{}
	for _, s := range train {
		a.TrainFingerprints = append(a.TrainFingerprints, Fingerprint(s.Input))
		groups[Fingerprint(s.Group)] = true
		labels[s.Label]++
		if len(s.Input) > p.MaxInputBytes {
			return Artifact{}, ErrInputLimit
		}
	}
	for g := range groups {
		a.TrainGroups = append(a.TrainGroups, g)
	}
	sort.Strings(a.TrainGroups)
	a.Meta.TrainingCount = len(train)
	if labels["benign"] == 0 || labels["malicious"] == 0 {
		return Artifact{}, errors.New("both training classes required")
	}
	if e := validate(&a); e != nil {
		return Artifact{}, e
	}
	// Deterministic full-batch gradient descent, zero initialization; no holdout
	// samples enter vocabulary, threshold selection or optimization.
	for epoch := 0; epoch < o.Epochs; epoch++ {
		gradient := make([]float64, p.Dimensions)
		gb := 0.0
		for _, s := range train {
			x, e := features(ctx, s.Input, p.Dimensions, time.Time{})
			if e != nil {
				return Artifact{}, e
			}
			z := a.Bias
			for _, f := range x {
				z += a.Weights[f.index] * f.value
			}
			y := 0.0
			if s.Label == "malicious" {
				y = 1
			}
			delta := sigmoid(z) - y
			gb += delta
			for _, f := range x {
				gradient[f.index] += delta * f.value
			}
		}
		for i := range a.Weights {
			a.Weights[i] -= o.LearningRate * (gradient[i]/float64(len(train)) + o.L2*a.Weights[i])
		}
		a.Bias -= o.LearningRate * gb / float64(len(train))
	}
	return a, validate(&a)
}

type Report struct {
	DatasetVersion    string  `json:"dataset_version"`
	DatasetProvenance string  `json:"dataset_provenance"`
	DatasetLicense    string  `json:"dataset_license"`
	DatasetSHA256     string  `json:"dataset_sha256"`
	ModelVersion      string  `json:"model_version"`
	Synthetic         bool    `json:"synthetic"`
	TP                int     `json:"tp"`
	FP                int     `json:"fp"`
	TN                int     `json:"tn"`
	FN                int     `json:"fn"`
	Precision         float64 `json:"precision"`
	Recall            float64 `json:"recall"`
	FPR               float64 `json:"fpr"`
	FNR               float64 `json:"fnr"`
	RegressionCount   int     `json:"regression_count"`
	RegressionMisses  int     `json:"regression_misses"`
	P50Nanos          int64   `json:"p50_ns"`
	P95Nanos          int64   `json:"p95_ns"`
	P99Nanos          int64   `json:"p99_ns"`
	Environment       string  `json:"environment"`
}

func Evaluate(ctx context.Context, m *Model, d Dataset) (Report, error) {
	if e := ValidateDataset(d); e != nil {
		return Report{}, e
	}
	r := Report{DatasetSHA256: digestDataset(d), DatasetVersion: d.Version, DatasetProvenance: d.Provenance, DatasetLicense: d.License, ModelVersion: m.Meta().Version, Synthetic: d.Synthetic, Environment: runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH}
	train := map[string]bool{}
	for _, f := range m.artifact.TrainFingerprints {
		train[f] = true
	}
	groups := map[string]bool{}
	for _, g := range m.artifact.TrainGroups {
		groups[g] = true
	}
	var durations []int64
	for _, s := range d.Samples {
		if s.Split == "train" {
			continue
		}
		if train[Fingerprint(s.Input)] || groups[Fingerprint(s.Group)] {
			return r, errors.New("evaluation overlaps model training manifest")
		}
		p, e := m.Predict(ctx, s.Input)
		if e != nil {
			return r, fmt.Errorf("evaluation prediction failed: %w", e)
		}
		durations = append(durations, int64(p.Duration))
		if s.Split == "regression" {
			r.RegressionCount++
			if !p.Malicious {
				r.RegressionMisses++
			}
			continue
		}
		if s.Label == "malicious" {
			if p.Malicious {
				r.TP++
			} else {
				r.FN++
			}
		} else {
			if p.Malicious {
				r.FP++
			} else {
				r.TN++
			}
		}
	}
	if r.TP+r.FN == 0 || r.TN+r.FP == 0 || r.RegressionCount == 0 {
		return r, errors.New("both eval classes and malicious regression partition required")
	}
	r.Precision = ratio(r.TP, r.TP+r.FP)
	r.Recall = ratio(r.TP, r.TP+r.FN)
	r.FPR = ratio(r.FP, r.FP+r.TN)
	r.FNR = 1 - r.Recall
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	r.P50Nanos = percentile(durations, .5)
	r.P95Nanos = percentile(durations, .95)
	r.P99Nanos = percentile(durations, .99)
	return r, nil
}
func ratio(n, d int) float64 {
	if d == 0 {
		return 0
	}
	return float64(n) / float64(d)
}
func percentile(a []int64, q float64) int64 { return a[int(math.Ceil(float64(len(a))*q))-1] }

type Gates struct {
	MinPrecision  float64 `json:"min_precision"`
	MinRecall     float64 `json:"min_recall"`
	MaxFPR        float64 `json:"max_fpr"`
	MinBenign     int     `json:"min_benign"`
	MinMalicious  int     `json:"min_malicious"`
	MinRegression int     `json:"min_regression"`
	MaxP95Nanos   int64   `json:"max_p95_ns"`
}

func DefaultGates(mode string) (Gates, error) {
	p, e := ProfileFor(mode)
	return Gates{.98, .98, .005, 1000, 200, 20, int64(p.BudgetMillis) * int64(time.Millisecond)}, e
}
func CheckGates(r Report, g Gates) error {
	if !finite(g.MinPrecision) || !finite(g.MinRecall) || !finite(g.MaxFPR) || g.MinPrecision < .98 || g.MinPrecision > 1 || g.MinRecall < .98 || g.MinRecall > 1 || g.MaxFPR < 0 || g.MaxFPR > .005 || g.MinBenign < 1000 || g.MinMalicious < 200 || g.MinRegression < 20 || g.MaxP95Nanos <= 0 {
		return errors.New("invalid or weaker-than-baseline release gates")
	}
	if r.Synthetic || !validDigest(r.DatasetSHA256) || r.ModelVersion == "" || r.TP < 0 || r.FP < 0 || r.TN < 0 || r.FN < 0 || r.RegressionMisses < 0 {
		return errors.New("invalid/synthetic release evaluation")
	}
	if r.DatasetVersion == "" || r.DatasetProvenance == "" || r.DatasetLicense == "" || r.Environment == "" || r.TP > 100000 || r.FP > 100000 || r.TN > 100000 || r.FN > 100000 || r.RegressionCount > 100000 {
		return errors.New("evaluation provenance/counts invalid")
	}
	if r.P50Nanos <= 0 || r.P50Nanos > r.P95Nanos || r.P95Nanos > r.P99Nanos {
		return errors.New("evaluation latency quantiles invalid")
	}
	if r.TN+r.FP < g.MinBenign || r.TP+r.FN < g.MinMalicious || r.RegressionCount < g.MinRegression || r.RegressionMisses != 0 {
		return errors.New("release sample/regression gate failed")
	}
	if r.Precision != ratio(r.TP, r.TP+r.FP) || r.Recall != ratio(r.TP, r.TP+r.FN) || r.FPR != ratio(r.FP, r.FP+r.TN) || r.FNR != 1-r.Recall {
		return errors.New("inconsistent confusion matrix metrics")
	}
	if r.Precision < g.MinPrecision || r.Recall < g.MinRecall || r.FPR > g.MaxFPR || r.P95Nanos <= 0 || r.P95Nanos > g.MaxP95Nanos {
		return errors.New("release precision/recall/FPR/latency gate failed")
	}
	return nil
}

// Release recomputes metrics locally; a user-supplied report cannot promote a
// candidate. The signed artifact binds the evaluated model, data hash and gates.
func Release(ctx context.Context, m *Model, d Dataset, g Gates, path string, key ed25519.PrivateKey) (Report, error) {
	r, e := Evaluate(ctx, m, d)
	if e != nil {
		return r, e
	}
	if m.Meta().Synthetic {
		return r, errors.New("synthetic-trained model cannot be released")
	}
	if e = CheckGates(r, g); e != nil {
		return r, e
	}
	a := m.ArtifactCopy()
	a.Evaluation = &r
	a.ReleaseGates = &g
	a.Released = true
	return r, Save(path, a, key)
}
