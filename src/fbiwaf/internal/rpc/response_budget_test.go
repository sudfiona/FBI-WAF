package rpc

import (
	"context"
	"strings"
	"testing"
	"time"

	wafpb "fbiwaf/internal/pb"
)

func TestResponseScanEvidenceBudgetWire(t *testing.T) {
	_, conn := eventWireClient(t, true)
	const count = 4096
	input := strings.Repeat("13812345678 ", count)
	body := []byte(input)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := wafpb.NewResponseScanServiceClient(conn).ScanResponse(ctx, &wafpb.HTTPResponseContext{
		SiteId: "site-b", TraceId: "response-budget", Body: body, EnableMaskSensitive: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.TraceId != "response-budget" || out.Verdict != wafpb.Verdict_VERDICT_ALLOW {
		t.Fatalf("unexpected scan identity/verdict: %q %v", out.TraceId, out.Verdict)
	}
	if len(out.Evidences) == 0 || len(out.Evidences) > 128 {
		t.Fatalf("response evidence count must be bounded, got %d", len(out.Evidences))
	}
	extra := out.Evidences[0].Extra
	if extra["diagnostic"] != "response_evidence_truncated" || extra["candidate_count"] != "4096" || extra["omitted_evidence_count"] != "3968" {
		t.Fatalf("wire lost bounded count diagnostics: %v", extra)
	}
	if string(out.MaskedBody) != strings.Repeat("138****5678 ", count) {
		t.Fatal("evidence limit truncated response masking")
	}
	if string(body) != input {
		t.Fatal("scan mutated caller request body")
	}
	for _, e := range out.Evidences {
		if e.PayloadSnippet != "" || strings.Contains(e.Reason, "13812345678") {
			t.Fatal("response evidence disclosed an unmasked candidate")
		}
	}
}
