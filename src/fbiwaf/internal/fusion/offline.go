package fusion

import (
	"fmt"
	"strings"
)

// OfflineCase contains recorded module outputs, not a request to execute any
// detector or send traffic. Expected is an optional adjudicated verdict.
type OfflineCase struct {
	ID       string      `json:"id"`
	Context  HTTPContext `json:"context"`
	Results  []Result    `json:"results"`
	Expected string      `json:"expected,omitempty"`
}

type OfflineDataset struct {
	Version    string        `json:"version"`
	Provenance string        `json:"provenance"`
	Synthetic  *bool         `json:"synthetic"`
	Cases      []OfflineCase `json:"cases"`
}

type OfflineDecision struct {
	Verdict string  `json:"verdict"`
	Score   float64 `json:"score"`
}

type OfflineRow struct {
	ID        string          `json:"id"`
	Expected  string          `json:"expected,omitempty"`
	Baseline  OfflineDecision `json:"baseline"`
	Candidate OfflineDecision `json:"candidate"`
	Changed   bool            `json:"changed"`
}

type OfflineReport struct {
	Version             string         `json:"dataset_version"`
	Provenance          string         `json:"provenance"`
	Synthetic           bool           `json:"synthetic"`
	Scope               string         `json:"scope"`
	Cases               int            `json:"cases"`
	Labeled             int            `json:"labeled"`
	Changed             int            `json:"changed"`
	BaselineMismatches  int            `json:"baseline_mismatches"`
	CandidateMismatches int            `json:"candidate_mismatches"`
	BaselineCounts      map[string]int `json:"baseline_counts"`
	CandidateCounts     map[string]int `json:"candidate_counts"`
	Rows                []OfflineRow   `json:"rows"`
}

// SimulatePolicies uses the production pure Merge function. Blacklist state,
// detector invocation, scheduler failures, latency and auto-bans are out of scope.
func SimulatePolicies(d OfflineDataset, baseline, candidate Policy) (OfflineReport, error) {
	var report OfflineReport
	if strings.TrimSpace(d.Version) == "" || len(d.Version) > 128 || strings.TrimSpace(d.Provenance) == "" || len(d.Provenance) > 2048 || d.Synthetic == nil {
		return report, fmt.Errorf("version, provenance and explicit synthetic are required")
	}
	if len(d.Cases) < 1 || len(d.Cases) > 10000 {
		return report, fmt.Errorf("cases must contain 1..10000 entries")
	}
	if err := baseline.Validate(); err != nil {
		return report, fmt.Errorf("baseline: %w", err)
	}
	if err := candidate.Validate(); err != nil {
		return report, fmt.Errorf("candidate: %w", err)
	}
	seen := make(map[string]bool, len(d.Cases))
	for i, c := range d.Cases {
		if strings.TrimSpace(c.Context.TraceID) == "" || len(c.Context.TraceID) > 128 {
			return OfflineReport{}, fmt.Errorf("case %d: context.trace_id is required and bounded", i)
		}
		if strings.TrimSpace(c.ID) == "" || len(c.ID) > 128 || strings.ContainsAny(c.ID, "\r\n\x00") || seen[c.ID] {
			return OfflineReport{}, fmt.Errorf("case %d: id must be unique, nonempty and bounded", i)
		}
		seen[c.ID] = true
		if len(c.Results) > 64 {
			return OfflineReport{}, fmt.Errorf("case %d: at most 64 module results", i)
		}
		for _, result := range c.Results {
			if result.TraceID != "" && result.TraceID != c.Context.TraceID {
				return OfflineReport{}, fmt.Errorf("case %d: module trace_id differs from context", i)
			}
			if result.Source < ModuleGateway || result.Source > ModuleResponseScan || (result.Verdict != Allow && result.Verdict != Observe && result.Verdict != Block) || !finite(result.Confidence) || result.Confidence < 0 || result.Confidence > 1 {
				return OfflineReport{}, fmt.Errorf("case %d: invalid module result", i)
			}
			if len(result.Evidences) > 128 || len(result.Diagnostics) != 0 {
				return OfflineReport{}, fmt.Errorf("case %d: excessive evidence or diagnostic result is not a clean simulation input", i)
			}
			if result.Verdict != Allow && (result.Confidence == 0 || result.RiskLevel < RiskInfo || result.RiskLevel > RiskCritical || len(result.Evidences) == 0) {
				return OfflineReport{}, fmt.Errorf("case %d: hit requires valid risk, confidence and evidence", i)
			}
			for _, e := range result.Evidences {
				if !finite(e.Confidence) || e.Confidence < 0 || e.Confidence > 1 {
					return OfflineReport{}, fmt.Errorf("case %d: invalid evidence confidence", i)
				}
			}
		}
		if c.Expected != "" && c.Expected != "ALLOW" && c.Expected != "OBSERVE" && c.Expected != "BLOCK" {
			return OfflineReport{}, fmt.Errorf("case %d: expected must be ALLOW, OBSERVE or BLOCK", i)
		}
	}
	report = OfflineReport{Version: d.Version, Provenance: d.Provenance, Synthetic: *d.Synthetic,
		Scope: "pure_merge_recorded_evidence_only", Cases: len(d.Cases),
		BaselineCounts:  map[string]int{"ALLOW": 0, "OBSERVE": 0, "BLOCK": 0},
		CandidateCounts: map[string]int{"ALLOW": 0, "OBSERVE": 0, "BLOCK": 0}, Rows: make([]OfflineRow, 0, len(d.Cases))}
	for _, c := range d.Cases {
		// Merge sanitizes result evidence in a local slice header. Give each run
		// a fresh outer slice so a later implementation cannot cross-contaminate.
		b := Merge(c.Context, baseline, append([]Result(nil), c.Results...))
		n := Merge(c.Context, candidate, append([]Result(nil), c.Results...))
		bv, nv := b.Verdict.String(), n.Verdict.String()
		report.BaselineCounts[bv]++
		report.CandidateCounts[nv]++
		changed := bv != nv
		if changed {
			report.Changed++
		}
		if c.Expected != "" {
			report.Labeled++
			if bv != c.Expected {
				report.BaselineMismatches++
			}
			if nv != c.Expected {
				report.CandidateMismatches++
			}
		}
		report.Rows = append(report.Rows, OfflineRow{ID: c.ID, Expected: c.Expected,
			Baseline: OfflineDecision{Verdict: bv, Score: b.Score}, Candidate: OfflineDecision{Verdict: nv, Score: n.Score}, Changed: changed})
	}
	return report, nil
}
