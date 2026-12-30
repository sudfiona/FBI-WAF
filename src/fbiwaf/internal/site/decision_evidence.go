package site

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/evidence"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/tx"
)

type decisionSnapshot struct {
	PolicyVersion string              `json:"policy_version"`
	Profile       string              `json:"profile"`
	InputHash     string              `json:"input_hash"`
	Final         fusion.FinalVerdict `json:"final"`
}

// Write success is only an accepted response write, not proof of client receipt.
type decisionResponseWriter struct {
	http.ResponseWriter
	transaction *tx.Transaction
}

func (w *decisionResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *decisionResponseWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	if err != nil || n != len(b) {
		w.transaction.SetTX("response_write_failed", "1")
	}
	return n, err
}

func (r *Runtime) initDecisionEvidence(cfg *config.Config) {
	if cfg.Evidence.Path == "" {
		return
	}
	if err := config.ValidateEvidence(cfg); err != nil {
		r.evidenceErr = err
		return
	}
	if err := os.MkdirAll(filepath.Dir(cfg.Evidence.Path), 0700); err != nil {
		r.evidenceErr = err
		return
	}
	r.evidenceStore, r.evidenceErr = evidence.Open(cfg.Evidence.Path, evidence.Options{MaxIndexEntries: cfg.Evidence.MaxIndexEntries, MaxRecordBytes: cfg.Evidence.MaxRecordBytes, MaxFileBytes: cfg.Evidence.MaxFileBytes})
}

// EvidenceJournal is read-only to callers of the management integration.
func (r *Runtime) EvidenceJournal() *evidence.Store { return r.evidenceStore }
func (r *Runtime) EvidenceAvailable() bool {
	r.evidenceMu.RLock()
	err := r.evidenceErr
	r.evidenceMu.RUnlock()
	if err != nil || r.evidenceStore == nil {
		return false
	}
	return r.evidenceStore.Health().Available
}

func sourceName(s fusion.Source) string {
	switch s {
	case fusion.ModuleRuleEngine:
		return "rule_engine"
	case fusion.ModuleSemanticEngine:
		return "semantic"
	case fusion.ModuleCMSHarden:
		return "cms"
	case fusion.ModuleBotCC:
		return "botcc"
	case fusion.ModuleGateway:
		return "gateway"
	default:
		return "unknown"
	}
}

func effectiveTenant(tenant string) string {
	if tenant == "" {
		return "default"
	}
	return tenant
}

// setDecisionEvidence captures the exact policy and final decision before any action.
// Payloads and arbitrary module text never enter this minimal metadata journal.
func (r *Runtime) setDecisionEvidence(t *tx.Transaction, p fusion.Policy, f fusion.FinalVerdict) {
	if p.DecisionProfile != "normalized-v1" {
		return
	}
	snapshot := decisionSnapshot{PolicyVersion: p.Version, Profile: p.DecisionProfile, Final: f}
	hasher := sha256.New()
	_ = json.NewEncoder(hasher).Encode(struct {
		Method        string
		URI           string
		Host          string
		ClientIP      string
		Country       string
		BodyTruncated bool
		Body          []byte
		Header        http.Header
	}{t.Method, t.RequestURI, t.Host, t.RemoteIP.String(), t.GetTX("geo_country"), t.BodyCut, t.Body, t.Header})
	snapshot.InputHash = hex.EncodeToString(hasher.Sum(nil))
	rec := decisionRecord(t, snapshot, "final_verdict", "PENDING", 0)
	rec.TenantID = effectiveTenant(t.GetTX("decision_tenant_id"))
	b, err := json.Marshal(rec)
	if err != nil {
		t.SetTX("decision_evidence_status", "UNAVAILABLE")
		return
	}
	t.SetTX("decision_snapshot", string(b))
	if err := r.appendDecisionRecord(rec); err != nil {
		t.SetTX("decision_evidence_status", "UNAVAILABLE")
	} else {
		t.SetTX("decision_evidence_status", "PARTIAL")
	}
}

func decisionRecord(t *tx.Transaction, s decisionSnapshot, event, result string, d time.Duration) evidence.Record {
	f := s.Final
	rec := evidence.Record{TraceID: t.ID, EventID: t.ID + "-" + event, SpanID: event, SiteID: f.SiteID, EventType: event, PolicyVersion: s.PolicyVersion, WAFVersion: config.Version, FinalAction: f.Verdict.String(), ExecutionResult: result, Status: "PARTIAL", ReasonCode: "DETECTION_COMPLETE", ConfigSource: s.Profile, DurationNS: d.Nanoseconds(), Score: f.Score, Confidence: f.Confidence, EffectiveWeights: map[string]float64{}}
	if f.CapabilityInsufficient {
		rec.ReasonCode = "CAPABILITY_INSUFFICIENT"
	}
	if f.ConflictPendingReview {
		rec.ReasonCode = "CONFLICT_PENDING_REVIEW"
	}
	if f.BlockReason == "whitelist matched" || f.BlockReason == "IP_WHITELIST" {
		rec.ReasonCode = "IP_WHITELIST"
	}
	if f.BlockReason == "POLICY_SKIP" {
		rec.ReasonCode = "POLICY_SKIP"
	}
	for _, src := range f.ExecutedModules {
		rec.ExecutedModules = append(rec.ExecutedModules, sourceName(src))
	}
	for src, w := range f.EffectiveWeights {
		rec.EffectiveWeights[sourceName(src)] = w
	}
	for src, status := range f.ModuleStatuses {
		m := evidence.ModuleResult{Module: sourceName(src), Status: string(status), InputHash: s.InputHash}
		for _, out := range f.ModuleOutputs {
			if out.Source == src {
				m.Score, m.Confidence = out.Score, out.Confidence
				b, _ := json.Marshal(out)
				sum := sha256.Sum256(b)
				m.OutputHash = hex.EncodeToString(sum[:])
			}
		}
		rec.ModuleResults = append(rec.ModuleResults, m)
	}
	for _, code := range []string{"CONFLICT_PENDING_REVIEW", "detection_capability_insufficient", "semantic_missing_score_capped", "rule_engine_unavailable"} {
		for _, actual := range f.Diagnostics {
			if actual == code {
				rec.Diagnostics = append(rec.Diagnostics, evidence.Diagnostic{Module: "verdict", Code: code, Status: "OBSERVED"})
				break
			}
		}
	}
	// Keep module order deterministic even when the verdict maps were decoded.
	for i := 0; i < len(rec.ModuleResults); i++ {
		for j := i + 1; j < len(rec.ModuleResults); j++ {
			if rec.ModuleResults[j].Module < rec.ModuleResults[i].Module {
				rec.ModuleResults[i], rec.ModuleResults[j] = rec.ModuleResults[j], rec.ModuleResults[i]
			}
		}
	}
	return rec
}

func (r *Runtime) appendDecisionRecord(rec evidence.Record) error {
	if r.evidenceStore == nil {
		return evidence.ErrUnavailable
	}
	_, err := r.evidenceStore.Append(rec)
	r.evidenceMu.Lock()
	r.evidenceErr = err
	r.evidenceMu.Unlock()
	return err
}

// A failed reliable decision write enters the preselected safety mode. It never
// silently reports a complete trace or waits for AI to pick a fallback.
func (r *Runtime) enforceEvidenceAvailability(w http.ResponseWriter, req *http.Request, s *Site, t *tx.Transaction, finish func(int, string)) bool {
	if t.GetTX("decision_evidence_status") != "UNAVAILABLE" {
		return false
	}
	t.SetTX("request_diagnostic", "EVIDENCE_UNAVAILABLE")
	mode := r.Config().Evidence.FailureMode
	if mode == "preserve_business" {
		return false
	}
	w.Header().Set("Retry-After", "1")
	r.blockResponse(w, req, s, http.StatusServiceUnavailable, "evidence store unavailable")
	finish(http.StatusServiceUnavailable, "error")
	return true
}

func (r *Runtime) finishDecisionEvidence(t *tx.Transaction, ev *audit.Event, status int, action string, d time.Duration) {
	raw := t.GetTX("decision_snapshot")
	if raw == "" {
		return
	}
	var rec evidence.Record
	if json.Unmarshal([]byte(raw), &rec) != nil {
		return
	}
	ev.FinalVerdict = rec.FinalAction
	ev.PolicyVersion = rec.PolicyVersion
	ev.DecisionProfile = rec.ConfigSource
	ev.DecisionScore = rec.Score
	if action == "pass" && rec.FinalAction == "OBSERVE" {
		ev.Action = "observe"
	}
	// The final verdict and actual response/action are separate facts.
	rec.EventType, rec.EventID, rec.SpanID = "action_execution", t.ID+"-action_execution", "action_execution"
	rec.ExecutionResult, rec.DurationNS = "RESPONSE_ATTEMPTED", d.Nanoseconds()
	if t.GetTX("response_write_failed") == "1" {
		rec.ExecutionResult = "WRITE_FAILED"
	}
	if action == "pass" {
		rec.UpstreamResult = "HTTP_" + strconv.Itoa(status)
	}
	if err := r.appendDecisionRecord(rec); err != nil {
		ev.EvidenceStatus = "UNAVAILABLE"
	} else if t.GetTX("decision_evidence_status") == "UNAVAILABLE" {
		ev.EvidenceStatus = "UNAVAILABLE"
	} else {
		ev.EvidenceStatus = "PARTIAL"
	}
}

func (r *Runtime) DecisionEvidenceHealth() map[string]any {
	configured := r.Config().Evidence.Path != ""
	r.evidenceMu.RLock()
	err := r.evidenceErr
	r.evidenceMu.RUnlock()
	healthy := configured && r.evidenceStore != nil && err == nil
	if r.evidenceStore != nil {
		h := r.evidenceStore.Health()
		healthy = healthy && h.Available && !h.Full
	}
	data := map[string]any{"configured": configured, "healthy": healthy, "scope": "local_decision_metadata", "failure_mode": r.Config().Evidence.FailureMode, "complete_trace_supported": false}
	if err != nil {
		code := "UNAVAILABLE"
		if errors.Is(err, evidence.ErrFull) {
			code = "CAPACITY_REACHED"
		}
		data["error_code"] = code
	}
	return data
}
