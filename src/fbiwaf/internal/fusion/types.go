// Package fusion implements the shared evidence, policy and decision core.
// Detectors supplied by callers are independent of any particular AI model.
package fusion

import "context"

type Verdict int

const (
	VerdictUnspecified Verdict = iota
	Allow
	Observe
	Block
)

func (v Verdict) String() string {
	switch v {
	case Allow:
		return "ALLOW"
	case Observe:
		return "OBSERVE"
	case Block:
		return "BLOCK"
	default:
		return "UNSPECIFIED"
	}
}

type RiskLevel int

const (
	RiskUnspecified RiskLevel = iota
	RiskInfo
	RiskLow
	RiskMedium
	RiskHigh
	RiskCritical
)

type Source int

const (
	ModuleUnspecified Source = iota
	ModuleGateway
	ModuleRuleEngine
	ModuleSemanticEngine
	ModuleCMSHarden
	ModuleBotCC
	ModuleRASP
	ModuleHIPS
	ModuleResponseScan
)

type Evidence struct {
	Source         Source            `json:"source"`
	Position       string            `json:"position,omitempty"`
	AttackType     string            `json:"attack_type"`
	Confidence     float64           `json:"confidence"`
	PayloadSnippet string            `json:"payload_snippet,omitempty"`
	Reason         string            `json:"reason"`
	Extra          map[string]string `json:"extra,omitempty"`
}

type SessionContext struct {
	SessionID          string `json:"session_id"`
	Fingerprint        string `json:"fingerprint"`
	RequestCountWindow int64  `json:"request_count_window"`
	LastSeenTS         int64  `json:"last_seen_ts"`
	KnownGoodBot       bool   `json:"known_good_bot"`
}

// HTTPContext is a detached request snapshot. Never pass a mutable transaction
// to concurrent detectors. Center gives each detector its own copy.
type HTTPContext struct {
	TraceID string `json:"trace_id"`
	SiteID  string `json:"site_id"`
	// TenantID is the request-time ownership snapshot; empty means unknown.
	TenantID        string            `json:"tenant_id"`
	ClientIP        string            `json:"client_ip"`
	ClientPort      string            `json:"client_port,omitempty"`
	Method          string            `json:"method"`
	URI             string            `json:"uri"`
	RawPath         string            `json:"raw_path"`
	Headers         map[string]string `json:"headers,omitempty"`
	RawBody         []byte            `json:"raw_body,omitempty"`
	BodyTruncated   bool              `json:"body_truncated,omitempty"`
	DecodedParams   map[string]string `json:"decoded_params,omitempty"`
	Cookies         map[string]string `json:"cookies,omitempty"`
	IsMirrorTraffic bool              `json:"is_mirror_traffic"`
	IsHTTPS         bool              `json:"is_https"`
	UserAgent       string            `json:"user_agent,omitempty"`
	Session         SessionContext    `json:"session"`
}

type Result struct {
	Status            ModuleStatus `json:"status,omitempty"`
	Score             float64      `json:"score,omitempty"`
	CriticalConfirmed bool         `json:"critical_confirmed,omitempty"`
	Conflict          bool         `json:"conflict,omitempty"`
	TraceID           string       `json:"trace_id"`
	Source            Source       `json:"source"`
	Verdict           Verdict      `json:"verdict"`
	RiskLevel         RiskLevel    `json:"risk_level"`
	Confidence        float64      `json:"confidence"`
	Evidences         []Evidence   `json:"evidences"`
	Diagnostics       []string     `json:"diagnostics,omitempty"`
}

type FinalVerdict struct {
	ModuleOutputs          []Result                `json:"module_outputs,omitempty"`
	RawScore               float64                 `json:"raw_score,omitempty"`
	ExecutedModules        []Source                `json:"executed_modules,omitempty"`
	EffectiveWeights       map[Source]float64      `json:"effective_weights,omitempty"`
	ExecutedWeight         float64                 `json:"executed_weight,omitempty"`
	ModuleStatuses         map[Source]ModuleStatus `json:"module_statuses,omitempty"`
	CapabilityInsufficient bool                    `json:"capability_insufficient,omitempty"`
	ConflictPendingReview  bool                    `json:"conflict_pending_review,omitempty"`
	Confidence             float64                 `json:"confidence,omitempty"`
	TraceID                string                  `json:"trace_id"`
	SiteID                 string                  `json:"site_id"`
	Verdict                Verdict                 `json:"verdict"`
	RiskLevel              RiskLevel               `json:"risk_level"`
	Evidences              []Evidence              `json:"evidences"`
	BlockReason            string                  `json:"block_reason"`
	BlockTTLSec            int64                   `json:"block_ttl_sec"`
	Score                  float64                 `json:"score"`
	Diagnostics            []string                `json:"diagnostics,omitempty"`
}

// Detector must honor cancellation where possible. An uncooperative detector
// retains its bounded concurrency slot until it returns; it cannot spawn an
// unbounded number of goroutines through the scheduler.
type Detector func(context.Context, HTTPContext) (Result, error)

func cloneMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	n := make(map[string]string, len(m))
	for k, v := range m {
		n[k] = v
	}
	return n
}

func cloneContext(c HTTPContext) HTTPContext {
	c.RawBody = append([]byte(nil), c.RawBody...)
	c.Headers = cloneMap(c.Headers)
	c.DecodedParams = cloneMap(c.DecodedParams)
	c.Cookies = cloneMap(c.Cookies)
	return c
}

func cloneEvidence(e Evidence) Evidence { e.Extra = cloneMap(e.Extra); return e }

func cloneResult(r Result) Result {
	r.Evidences = append([]Evidence(nil), r.Evidences...)
	for i := range r.Evidences {
		r.Evidences[i] = cloneEvidence(r.Evidences[i])
	}
	r.Diagnostics = append([]string(nil), r.Diagnostics...)
	return r
}

func cloneFinal(f FinalVerdict) FinalVerdict {
	f.ModuleOutputs = append([]Result(nil), f.ModuleOutputs...)
	for i := range f.ModuleOutputs {
		f.ModuleOutputs[i] = cloneResult(f.ModuleOutputs[i])
	}
	f.ExecutedModules = append([]Source(nil), f.ExecutedModules...)
	if f.EffectiveWeights != nil {
		m := make(map[Source]float64, len(f.EffectiveWeights))
		for k, v := range f.EffectiveWeights {
			m[k] = v
		}
		f.EffectiveWeights = m
	}
	if f.ModuleStatuses != nil {
		m := make(map[Source]ModuleStatus, len(f.ModuleStatuses))
		for k, v := range f.ModuleStatuses {
			m[k] = v
		}
		f.ModuleStatuses = m
	}
	f.Evidences = append([]Evidence(nil), f.Evidences...)
	for i := range f.Evidences {
		f.Evidences[i] = cloneEvidence(f.Evidences[i])
	}
	f.Diagnostics = append([]string(nil), f.Diagnostics...)
	return f
}
