package fusion

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"testing"

	wafpb "fbiwaf/internal/pb"
	"google.golang.org/protobuf/proto"
)

// Synthetic candidates exercise allocation and masking mechanics, not real PII
// accuracy, identity validity, or production throughput.
func responseBudgetBody(size int) ([]byte, int) {
	const phone = "13900000000"
	count := (size - len(phone)) / (len(phone) + 1)
	body := bytes.Repeat([]byte(phone+" "), count)
	body = append(body, bytes.Repeat([]byte(" "), size-len(body)-len(phone))...)
	return append(body, phone...), count + 1
}

func TestResponseEvidenceBudgetMasksEntireBody(t *testing.T) {
	body, count := responseBudgetBody(8 << 20)
	original := bytes.Clone(body)
	out := ScanResponse(HTTPResponseContext{TraceID: "budget-test", Body: body, EnableMaskSensitive: true})
	if out.TraceID != "budget-test" || out.Verdict != Allow {
		t.Fatalf("unexpected result metadata: trace=%q verdict=%v", out.TraceID, out.Verdict)
	}
	if len(out.MaskedBody) != len(body) || bytes.Contains(out.MaskedBody, []byte("13900000000")) || bytes.Count(out.MaskedBody, []byte("139****0000")) != count {
		t.Fatal("masking did not cover every candidate through the body tail")
	}
	if !bytes.HasSuffix(out.MaskedBody, []byte("139****0000")) {
		t.Fatal("last candidate was not masked")
	}
	if !bytes.Equal(body, original) {
		t.Fatal("scan mutated caller-owned input")
	}
	if len(out.Evidences) != 128 {
		t.Fatalf("response evidence budget exceeded: got %d, want 128", len(out.Evidences))
	}
	extra := out.Evidences[0].Extra
	if extra["diagnostic"] != "response_evidence_truncated" || extra["candidate_count"] != strconv.Itoa(count) || extra["omitted_evidence_count"] != strconv.Itoa(count-128) {
		t.Fatalf("missing bounded count summary: %v", extra)
	}
	encoded, err := json.Marshal(out.Evidences)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte("13900000000")) {
		t.Fatal("evidence contains original candidate")
	}
	// The output owns its bytes even when the caller retains the input.
	out.MaskedBody[0] = '!'
	if !bytes.Equal(body, original) {
		t.Fatal("result aliases caller-owned input")
	}
}

func TestResponseEvidenceBudgetPreservesBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
		count             int
	}{
		{"rejected_identity_then_phone_in_digit_run", "11000020000101000013900000000", "11000020000101000013900000000", 0},
		{"rejected_identity_then_identity_in_digit_run", "0110000200001010000110000200001010000", "0110000200001010000110000200001010000", 0},
		{"rejected_identity_before_x_boundary_phone", "11000020000101000X13900000000", "11000020000101000X139****0000", 1},
		{"adjacent_x_identity_and_phone", "11000020000101000X 13900000000", "110***********000X 139****0000", 2},
		{"unicode_separator", "中13900000000文", "中139****0000文", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(tc.input)
			out := ScanResponse(HTTPResponseContext{Body: body, EnableMaskSensitive: true})
			if string(out.MaskedBody) != tc.want || len(out.Evidences) != tc.count || string(body) != tc.input {
				t.Fatalf("boundary mismatch: masked=%q evidence=%d", out.MaskedBody, len(out.Evidences))
			}
		})
	}
}

func TestResponseEvidenceBudgetThresholdAndDetectOnly(t *testing.T) {
	for _, count := range []int{0, 1, 128, 129, 512} {
		for _, mask := range []bool{false, true} {
			t.Run(fmt.Sprintf("count_%d/mask_%v", count, mask), func(t *testing.T) {
				body := bytes.Repeat([]byte("13900000000 "), count)
				out := ScanResponse(HTTPResponseContext{Body: body, EnableMaskSensitive: mask})
				if len(out.Evidences) != min(count, 128) {
					t.Fatalf("evidence count=%d", len(out.Evidences))
				}
				if !mask && !bytes.Equal(out.MaskedBody, body) {
					t.Fatal("detect-only scan changed response")
				}
				for i, e := range out.Evidences {
					if e.Source != ModuleResponseScan || e.AttackType != "sensitive_leak" || e.Confidence != .8 || e.Reason != "phone candidate detected" || e.PayloadSnippet != "" {
						t.Fatalf("unexpected evidence: %+v", e)
					}
					if (count <= 128 || i > 0) && len(e.Extra) != 0 {
						t.Fatal("summary must occur once, only on truncation")
					}
				}
			})
		}
	}
}

func TestResponseEvidenceBudgetLongDigitRun(t *testing.T) {
	// Ending a regexp match does not create a digit boundary for the next
	// FindIndex call, even after many rejected matches or at the input tail.
	run := bytes.Repeat([]byte("13900000000"), 24000)
	for _, suffix := range []string{"", " 13900000000"} {
		body := append(bytes.Clone(run), suffix...)
		want := append(bytes.Clone(run), bytes.ReplaceAll([]byte(suffix), []byte("13900000000"), []byte("139****0000"))...)
		out := ScanResponse(HTTPResponseContext{Body: body, EnableMaskSensitive: true})
		if !bytes.Equal(out.MaskedBody, want) || len(out.Evidences) != len(suffix)/12 {
			t.Fatalf("long digit run created a false boundary: suffix=%q evidence=%d", suffix, len(out.Evidences))
		}
	}
}

func TestResponseEvidenceBudgetMasksIdentityAfterCap(t *testing.T) {
	body := append(bytes.Repeat([]byte("13900000000 "), 129), "11000020000101000x"...)
	out := ScanResponse(HTTPResponseContext{Body: body, EnableMaskSensitive: true})
	if len(out.Evidences) != 128 || !bytes.HasSuffix(out.MaskedBody, []byte("110***********000x")) || out.Evidences[0].Extra["candidate_count"] != "130" {
		t.Fatal("evidence cap skipped a different candidate type at the tail")
	}
}

func BenchmarkResponseEvidenceBudget(b *testing.B) {
	for _, size := range []int{128 << 10, 8 << 20} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			body, _ := responseBudgetBody(size)
			request := HTTPResponseContext{Body: body, EnableMaskSensitive: true}
			out := ScanResponse(request)
			// Model the existing RPC conversion without timing protobuf work.
			wire := &wafpb.ResponseScanResult{Verdict: wafpb.Verdict(out.Verdict), MaskedBody: out.MaskedBody}
			for _, e := range out.Evidences {
				wire.Evidences = append(wire.Evidences, &wafpb.Evidence{Source: wafpb.ModuleSource(e.Source), AttackType: e.AttackType, Confidence: e.Confidence, Reason: e.Reason, Extra: e.Extra})
			}
			wireBytes, evidenceCount := proto.Size(wire), len(out.Evidences)
			b.ReportAllocs()
			b.SetBytes(int64(size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				out = ScanResponse(request)
			}
			b.StopTimer()
			b.ReportMetric(float64(evidenceCount), "evidences/op")
			b.ReportMetric(float64(wireBytes), "wire_bytes/op")
			if len(out.MaskedBody) != size {
				b.Fatal("invalid output size")
			}
		})
	}
}
