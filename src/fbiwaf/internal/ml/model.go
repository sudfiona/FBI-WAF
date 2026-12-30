// Package ml implements a bounded, reproducible character n-gram logistic
// classifier. Its score is not a calibrated probability or a WAF verdict.
package ml

import (
	"bytes"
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
	"sort"
	"time"
)

const SchemaVersion = 1
const maxArtifactBytes = 16 << 20

type Profile struct {
	Dimensions    int `json:"dimensions"`
	MaxInputBytes int `json:"max_input_bytes"`
	BudgetMillis  int `json:"budget_millis"`
}

func ProfileFor(mode string) (Profile, error) {
	switch mode {
	case "low":
		return Profile{4096, 4096, 3}, nil
	case "standard":
		return Profile{16384, 16384, 8}, nil
	case "high":
		return Profile{65536, 65536, 25}, nil
	default:
		return Profile{}, fmt.Errorf("unknown model mode %q", mode)
	}
}

type ModelMeta struct {
	Version           string  `json:"version"`
	Mode              string  `json:"mode"`
	Algorithm         string  `json:"algorithm"`
	DatasetSHA256     string  `json:"dataset_sha256"`
	DatasetVersion    string  `json:"dataset_version"`
	DatasetProvenance string  `json:"dataset_provenance"`
	DatasetLicense    string  `json:"dataset_license"`
	Synthetic         bool    `json:"synthetic"`
	TrainingCount     int     `json:"training_count"`
	Epochs            int     `json:"epochs"`
	LearningRate      float64 `json:"learning_rate"`
	L2                float64 `json:"l2"`
	Environment       string  `json:"environment"`
}

type Artifact struct {
	Schema            int       `json:"schema"`
	Meta              ModelMeta `json:"meta"`
	Profile           Profile   `json:"profile"`
	Threshold         float64   `json:"threshold"`
	Bias              float64   `json:"bias"`
	Weights           []float64 `json:"weights"`
	TrainFingerprints []string  `json:"train_fingerprints"`
	TrainGroups       []string  `json:"train_groups"`
	Evaluation        *Report   `json:"evaluation,omitempty"`
	ReleaseGates      *Gates    `json:"release_gates,omitempty"`
	Released          bool      `json:"released"`
}

type Envelope struct {
	Artifact  json.RawMessage `json:"artifact"`
	SHA256    string          `json:"sha256"`
	PublicKey []byte          `json:"public_key,omitempty"`
	Signature []byte          `json:"signature,omitempty"`
}

type Model struct{ artifact Artifact }
type Prediction struct {
	Confidence   float64       `json:"confidence"`
	Malicious    bool          `json:"malicious"`
	ModelVersion string        `json:"model_version"`
	Mode         string        `json:"mode"`
	InputBytes   int           `json:"input_bytes"`
	Duration     time.Duration `json:"duration_ns"`
}

var ErrInputLimit = errors.New("model input exceeds byte limit")
var ErrBudget = errors.New("model inference budget exceeded")

func (m *Model) Meta() ModelMeta { return m.artifact.Meta }

// Predict is safe for concurrent use. An error has no usable prediction: callers
// must discard it and follow their failure/degradation policy.
func (m *Model) Predict(ctx context.Context, input string) (Prediction, error) {
	start := time.Now()
	if err := ctx.Err(); err != nil {
		return Prediction{}, err
	}
	if len(input) > m.artifact.Profile.MaxInputBytes {
		return Prediction{}, ErrInputLimit
	}
	deadline := start.Add(time.Duration(m.artifact.Profile.BudgetMillis) * time.Millisecond)
	x, err := features(ctx, input, m.artifact.Profile.Dimensions, deadline)
	if err != nil {
		return Prediction{}, err
	}
	z := m.artifact.Bias
	for _, f := range x {
		z += m.artifact.Weights[f.index] * f.value
	}
	if err := ctx.Err(); err != nil {
		return Prediction{}, err
	}
	if time.Now().After(deadline) {
		return Prediction{}, ErrBudget
	}
	score := sigmoid(z)
	return Prediction{score, score >= m.artifact.Threshold, m.artifact.Meta.Version, m.artifact.Meta.Mode, len(input), time.Since(start)}, nil
}

type feature struct {
	index int
	value float64
}

// ASCII case folding and byte n-grams preserve UTF-8 byte sequences. Binary
// presence features are L2-normalized. No regex or hand-authored attack weights.
func features(ctx context.Context, input string, dimensions int, deadline time.Time) ([]feature, error) {
	b := []byte(input)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	seen := make(map[int]struct{}, min(len(b)*3, dimensions))
	for i := range b {
		if i&127 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if !deadline.IsZero() && time.Now().After(deadline) {
				return nil, ErrBudget
			}
		}
		h := uint32(2166136261)
		for n := 1; n <= 4 && i+n <= len(b); n++ {
			h ^= uint32(b[i+n-1])
			h *= 16777619
			if n >= 2 {
				seen[int(h%uint32(dimensions))] = struct{}{}
			}
		}
	}
	indices := make([]int, 0, len(seen))
	for i := range seen {
		indices = append(indices, i)
	}
	sort.Ints(indices) // stable floating-point accumulation across Go map seeds
	x := make([]feature, 0, len(indices))
	if len(indices) > 0 {
		v := 1 / math.Sqrt(float64(len(indices)))
		for _, i := range indices {
			x = append(x, feature{i, v})
		}
	}
	return x, nil
}

func sigmoid(x float64) float64 {
	if x >= 0 {
		return 1 / (1 + math.Exp(-x))
	}
	e := math.Exp(x)
	return e / (1 + e)
}

func finite(x float64) bool { return !math.IsNaN(x) && !math.IsInf(x, 0) }
func validDigest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == sha256.Size
}

func validate(a *Artifact) error {
	p, err := ProfileFor(a.Meta.Mode)
	if err != nil {
		return err
	}
	if a.Schema != SchemaVersion || a.Profile != p || len(a.Weights) != p.Dimensions {
		return errors.New("unsupported schema or model dimensions/profile")
	}
	if a.Meta.Algorithm != "ascii-byte-ngram-2-4-fnv1a-binary-l2-logistic-v1" || a.Meta.Version == "" || len(a.Meta.Version) > 128 || a.Meta.DatasetVersion == "" || !validDigest(a.Meta.DatasetSHA256) {
		return errors.New("invalid model metadata")
	}
	if a.Meta.DatasetProvenance == "" || a.Meta.DatasetLicense == "" {
		return errors.New("model dataset provenance and license required")
	}
	if !finite(a.Bias) || !finite(a.Threshold) || a.Threshold <= 0 || a.Threshold >= 1 {
		return errors.New("invalid bias/threshold")
	}
	if a.Meta.Epochs < 1 || a.Meta.Epochs > 1000 || !finite(a.Meta.LearningRate) || a.Meta.LearningRate <= 0 || a.Meta.LearningRate > 10 || !finite(a.Meta.L2) || a.Meta.L2 < 0 || a.Meta.L2 > 1 {
		return errors.New("invalid training parameters")
	}
	for _, w := range a.Weights {
		if !finite(w) || math.Abs(w) > 1e6 {
			return errors.New("invalid/non-finite model weight")
		}
	}
	if math.Abs(a.Bias) > 1e6 || len(a.TrainFingerprints) != a.Meta.TrainingCount || a.Meta.TrainingCount < 2 || a.Meta.TrainingCount > 100000 {
		return errors.New("invalid training manifest")
	}
	for i, s := range a.TrainFingerprints {
		if !validDigest(s) || (i > 0 && s <= a.TrainFingerprints[i-1]) {
			return errors.New("invalid/duplicate training fingerprint")
		}
	}
	if len(a.TrainGroups) == 0 || len(a.TrainGroups) > a.Meta.TrainingCount {
		return errors.New("training lineage manifest required")
	}
	for i, s := range a.TrainGroups {
		if !validDigest(s) || (i > 0 && s <= a.TrainGroups[i-1]) {
			return errors.New("invalid/duplicate training lineage")
		}
	}
	if a.Released {
		if a.Evaluation == nil || a.ReleaseGates == nil || a.Meta.Synthetic {
			return errors.New("release requires real evaluation and gates")
		}
		if err := CheckGates(*a.Evaluation, *a.ReleaseGates); err != nil {
			return err
		}
		if a.Evaluation.ModelVersion != a.Meta.Version || a.ReleaseGates.MaxP95Nanos > int64(p.BudgetMillis)*int64(time.Millisecond) {
			return errors.New("release evaluation version/budget mismatch")
		}
	}
	return nil
}

// Save writes a hash envelope. A release additionally requires an Ed25519 key.
// SHA256 detects corruption; authenticity requires LoadTrusted with a pinned key.
func Save(path string, a Artifact, key ed25519.PrivateKey) error {
	if err := validate(&a); err != nil {
		return err
	}
	if a.Released && len(key) != ed25519.PrivateKeySize {
		return errors.New("release signing key required")
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	h := sha256.Sum256(raw)
	e := Envelope{Artifact: raw, SHA256: hex.EncodeToString(h[:])}
	if len(key) > 0 {
		if len(key) != ed25519.PrivateKeySize {
			return errors.New("invalid signing key")
		}
		e.PublicKey = key.Public().(ed25519.PublicKey)
		e.Signature = ed25519.Sign(key, raw)
	}
	encoded, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if len(encoded) > maxArtifactBytes {
		return errors.New("artifact size exceeds limit")
	}
	// Exclusive creation avoids silently overwriting a deployed model or key.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(encoded)
	if err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err == nil {
		err = ce
	}
	return err
}

func decodeStrict(raw []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return errors.New("trailing JSON content")
	}
	return nil
}

// Load reads only released artifacts and verifies their hash and embedded
// signature. A self-declared signing key is NOT a trust anchor; prefer LoadTrusted.
func Load(path string) (*Model, error) { return load(path, nil, true) }
func LoadTrusted(path string, key ed25519.PublicKey) (*Model, error) {
	if len(key) != ed25519.PublicKeySize {
		return nil, errors.New("pinned public key required")
	}
	return load(path, key, true)
}

// LoadCandidate is for offline evaluation only; never use it in a gateway.
func LoadCandidate(path string) (*Model, error) { return load(path, nil, false) }
func load(path string, key ed25519.PublicKey, released bool) (*Model, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxArtifactBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxArtifactBytes {
		return nil, errors.New("artifact size exceeds limit")
	}
	var e Envelope
	if err = decodeStrict(raw, &e); err != nil {
		return nil, err
	}
	h := sha256.Sum256(e.Artifact)
	if e.SHA256 != hex.EncodeToString(h[:]) {
		return nil, errors.New("model SHA256 mismatch")
	}
	var a Artifact
	if err = decodeStrict(e.Artifact, &a); err != nil {
		return nil, err
	}
	if err = validate(&a); err != nil {
		return nil, err
	}
	if released && !a.Released {
		return nil, errors.New("candidate model is not released")
	}
	if a.Released || len(e.Signature) > 0 || len(key) > 0 {
		if len(key) == 0 {
			key = e.PublicKey
		}
		if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, e.Artifact, e.Signature) {
			return nil, errors.New("model signature invalid")
		}
	}
	return &Model{a}, nil
}

// ArtifactCopy returns a detached candidate copy for offline pipelines.
func (m *Model) ArtifactCopy() Artifact {
	a := m.artifact
	a.Weights = append([]float64(nil), a.Weights...)
	a.TrainFingerprints = append([]string(nil), a.TrainFingerprints...)
	a.TrainGroups = append([]string(nil), a.TrainGroups...)
	if a.Evaluation != nil {
		r := *a.Evaluation
		a.Evaluation = &r
	}
	if a.ReleaseGates != nil {
		g := *a.ReleaseGates
		a.ReleaseGates = &g
	}
	return a
}
