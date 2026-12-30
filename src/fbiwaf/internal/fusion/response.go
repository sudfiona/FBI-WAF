package fusion

import (
	"regexp"
	"strconv"
)

type HTTPResponseContext struct {
	TraceID             string            `json:"trace_id"`
	SiteID              string            `json:"site_id"`
	StatusCode          int               `json:"status_code"`
	Headers             map[string]string `json:"headers"`
	Body                []byte            `json:"body"`
	EnableMaskSensitive bool              `json:"enable_mask_sensitive"`
}
type ResponseScanResult struct {
	TraceID    string     `json:"trace_id"`
	Verdict    Verdict    `json:"verdict"`
	Evidences  []Evidence `json:"evidences"`
	MaskedBody []byte     `json:"masked_body"`
}

var sensitiveNumbers = regexp.MustCompile(`[0-9]{17}[0-9Xx]|1[3-9][0-9]{9}`)

const maxResponseEvidences = 128

// ScanResponse masks candidate mainland phone/ID strings with digit boundaries.
// This is deterministic pattern detection, not identity verification or AI.
// Evidence retention is bounded independently of masking: every candidate is
// scanned, and truncation counts contain no original response data.
func ScanResponse(r HTTPResponseContext) ResponseScanResult {
	out := ResponseScanResult{TraceID: r.TraceID, Verdict: Allow, MaskedBody: append([]byte(nil), r.Body...), Evidences: []Evidence{}}
	candidates := 0
	for offset := 0; offset < len(r.Body); {
		loc := sensitiveNumbers.FindIndex(r.Body[offset:])
		if loc == nil {
			break
		}
		a, b := offset+loc[0], offset+loc[1]
		offset = b // The pattern is nonempty; retain FindAllIndex's nonoverlap rule.
		// Inspect original absolute neighbors, never the sliced or masked body:
		// a suffix within a long digit run must not become a new boundary.
		if (a > 0 && r.Body[a-1] >= '0' && r.Body[a-1] <= '9') || (b < len(r.Body) && r.Body[b] >= '0' && r.Body[b] <= '9') {
			continue
		}
		candidates++
		if len(out.Evidences) < maxResponseEvidences {
			typ := "phone"
			if b-a == 18 {
				typ = "identity_number"
			}
			out.Evidences = append(out.Evidences, Evidence{Source: ModuleResponseScan, AttackType: "sensitive_leak", Confidence: .8, Reason: typ + " candidate detected"})
		}
		if r.EnableMaskSensitive {
			for i := a + 3; i < b-4; i++ {
				out.MaskedBody[i] = '*'
			}
		}
	}
	if candidates > len(out.Evidences) {
		out.Evidences[0].Extra = map[string]string{
			"diagnostic":             "response_evidence_truncated",
			"candidate_count":        strconv.Itoa(candidates),
			"omitted_evidence_count": strconv.Itoa(candidates - len(out.Evidences)),
		}
	}
	return out
}
