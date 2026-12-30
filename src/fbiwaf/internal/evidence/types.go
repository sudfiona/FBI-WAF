// Package evidence stores append-only, metadata-only evidence in a SHA-256 chain.
// The chain detects alteration; it does not authenticate a writer or prevent an
// owner of the disk from rewriting the entire history (or deleting a valid suffix).
// External trusted checkpoints/signatures are required for that stronger claim.
package evidence

import (
	"errors"
	"time"
)

var (
	ErrFull           = errors.New("evidence: file capacity reached")
	ErrRecordTooLarge = errors.New("evidence: record too large")
	ErrCorrupt        = errors.New("evidence: corrupt or truncated chain")
	ErrClosed         = errors.New("evidence: closed")
	ErrUnavailable    = errors.New("evidence: unavailable; reopen and verify before retry")
	ErrNotFound       = errors.New("evidence: trace not found")
	ErrInvalidRecord  = errors.New("evidence: invalid metadata record")
	ErrLocked         = errors.New("evidence: already open")
	ErrBusy           = errors.New("evidence: another query is running")
	ErrQueryLimit     = errors.New("evidence: trace exceeds query result limit")
)

// Options are immutable after Open. Zero values select conservative bounded defaults.
type Options struct {
	MaxIndexEntries  int
	MaxLookupEntries int   // Default and hard maximum 1024; never return partial evidence.
	MaxRecordBytes   int   // Entire on-disk JSON envelope, including newline.
	MaxFileBytes     int64 // No retention eviction, truncation, or automatic rotation.
}

// Diagnostic contains machine identifiers, never raw error messages or request data.
type Diagnostic struct {
	Module string `json:"module"`
	Code   string `json:"code"`
	Status string `json:"status"`
}

// ModuleResult contains typed summaries and opaque references to separately secured objects.
type ModuleResult struct {
	Module     string  `json:"module"`
	Status     string  `json:"status"`
	Version    string  `json:"version,omitempty"`
	InputRef   string  `json:"input_ref,omitempty"`
	InputHash  string  `json:"input_hash,omitempty"`
	OutputHash string  `json:"output_hash,omitempty"`
	Score      float64 `json:"score"`
	Confidence float64 `json:"confidence"`
}

// Record intentionally has no free-form metadata, request body, URI, query, header,
// Cookie, Authorization, payload, or arbitrary diagnostic text fields. Callers must
// supply application-generated IDs/codes, never encode sensitive data into them.
// A correction is a NEW record with EventType CORRECTION and CorrectionOf set.
type Record struct {
	TraceID            string             `json:"trace_id"`
	EventID            string             `json:"event_id,omitempty"`
	SpanID             string             `json:"span_id,omitempty"`
	TenantID           string             `json:"tenant_id,omitempty"`
	SiteID             string             `json:"site_id"`
	NodeID             string             `json:"node_id,omitempty"`
	EventType          string             `json:"event_type"`
	PolicyVersion      string             `json:"policy_version"`
	WAFVersion         string             `json:"waf_version,omitempty"`
	RuleVersion        string             `json:"rule_version,omitempty"`
	ModelVersion       string             `json:"model_version,omitempty"`
	IntelVersion       string             `json:"intel_version,omitempty"`
	FinalAction        string             `json:"final_action,omitempty"`
	ExecutionResult    string             `json:"execution_result,omitempty"`
	UpstreamResult     string             `json:"upstream_result,omitempty"`
	Status             string             `json:"status,omitempty"`
	ReasonCode         string             `json:"reason_code,omitempty"`
	ConfigSource       string             `json:"config_source,omitempty"`
	DurationNS         int64              `json:"duration_ns"`
	Score              float64            `json:"score"`
	Confidence         float64            `json:"confidence"`
	ExecutedModules    []string           `json:"executed_modules,omitempty"`
	EffectiveWeights   map[string]float64 `json:"effective_weights,omitempty"`
	Diagnostics        []Diagnostic       `json:"diagnostics,omitempty"`
	ModuleResults      []ModuleResult     `json:"module_results,omitempty"`
	NormalizationSteps []string           `json:"normalization_steps,omitempty"`
	CorrectionOf       uint64             `json:"correction_of,omitempty"`
}

// Entry is the durable receipt. Sequence and Time are assigned by the Store.
// Hash is SHA256(encoding/json.Marshal({version,sequence,time,prev_hash,record})).
// Struct field order, UTC RFC3339Nano time and encoding/json's sorted map keys
// define this version's canonical representation; verification rejects other bytes.
type Entry struct {
	Version  int       `json:"version"`
	Sequence uint64    `json:"sequence"`
	Time     time.Time `json:"time"`
	PrevHash string    `json:"prev_hash"`
	Record   Record    `json:"record"`
	Hash     string    `json:"hash"`
}

// Health describes local acknowledged state, not an automatic full-disk scan.
// Call Verify to check disk integrity. Error is a fixed code, not raw request data.
type Health struct {
	Available       bool   `json:"available"`
	Closed          bool   `json:"closed"`
	Full            bool   `json:"full"`
	Records         uint64 `json:"records"`
	Bytes           int64  `json:"bytes"`
	IndexedEntries  int    `json:"indexed_entries"`
	MaxIndexEntries int    `json:"max_index_entries"`
	MaxRecordBytes  int    `json:"max_record_bytes"`
	MaxFileBytes    int64  `json:"max_file_bytes"`
	LastHash        string `json:"last_hash"`
	Error           string `json:"error,omitempty"`
}
