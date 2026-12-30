package fusion

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

// Fixed synthetic candidates test deterministic masking mechanics only. No
// conclusion about real PII recall or identity-number validity follows.
func TestSpec2T18ResponseMaskingPreservesCandidateBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
		evidenceCount     int
	}{
		{"phone", "phone=13900000000.", "phone=139****0000.", 1},
		{"identity", "id=110000200001010000.", "id=110***********0000.", 1},
		{"identity_lowercase_x", "id=11000020000101000x.", "id=110***********000x.", 1},
		{"both", "13900000000 / 110000200001010000", "139****0000 / 110***********0000", 2},
		{"long_digit_runs", "013900000000 139000000000 0110000200001010000 1100002000010100000", "013900000000 139000000000 0110000200001010000 1100002000010100000", 0},
		{"plain_business_text", "customer's order -- gift wrap", "customer's order -- gift wrap", 0},
		{"empty", "", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := []byte(tc.input)
			out := ScanResponse(HTTPResponseContext{TraceID: "synthetic-response", Body: input, EnableMaskSensitive: true})
			if string(out.MaskedBody) != tc.want || len(out.Evidences) != tc.evidenceCount || out.TraceID != "synthetic-response" || out.Verdict != Allow {
				t.Fatalf("mask mechanics: output=%q evidence=%d verdict=%v", out.MaskedBody, len(out.Evidences), out.Verdict)
			}
			if string(input) != tc.input {
				t.Fatal("scan mutated caller-owned response bytes")
			}
			for _, evidence := range out.Evidences {
				if evidence.Source != ModuleResponseScan || evidence.PayloadSnippet != "" || evidence.AttackType != "sensitive_leak" {
					t.Fatalf("unsafe response evidence: %+v", evidence)
				}
			}
			if tc.name == "both" {
				reasons := map[string]bool{}
				for _, evidence := range out.Evidences {
					reasons[evidence.Reason] = true
				}
				if !reasons["phone candidate detected"] || !reasons["identity_number candidate detected"] {
					t.Fatalf("both fixed candidate categories must be reported: %+v", out.Evidences)
				}
			}
			if tc.evidenceCount > 0 {
				b, err := json.Marshal(out.Evidences)
				if err != nil {
					t.Fatal(err)
				}
				for _, candidate := range []string{"13900000000", "110000200001010000", "11000020000101000x"} {
					if bytes.Contains(b, []byte(candidate)) {
						t.Fatalf("response evidence retained a fixed original: %s", b)
					}
				}
			}
		})
	}
}

func TestSpec2T19RepeatedEventsRefreshDefaultFiveMinuteBan(t *testing.T) {
	for _, source := range []Source{ModuleRASP, ModuleHIPS} {
		t.Run(map[Source]string{ModuleRASP: "rasp", ModuleHIPS: "hips"}[source], func(t *testing.T) {
			start := time.Unix(1800000000, 0)
			now := start
			center := NewCenter(Options{Now: func() time.Time { return now }})
			defer center.Close()
			if err := center.SetPolicy("synthetic-site", DefaultPolicy()); err != nil {
				t.Fatal(err)
			}
			if err := center.Heartbeat(Probe{ID: "synthetic-probe", SiteID: "synthetic-site", Runtime: "test"}); err != nil {
				t.Fatal(err)
			}
			event := Event{EventID: "fixed-event-1", TraceID: "fixed-trace-1", ProbeID: "synthetic-probe", SiteID: "synthetic-site", ClientIP: "192.0.2.19", Source: source, RiskLevel: RiskHigh, HookType: "synthetic_check", EventType: "synthetic_check", Statement: "fixed harmless event"}
			first := center.ReportEvent(event)
			if !first.Accepted || !first.Banned || first.AlertID == "" {
				t.Fatalf("initial event: %+v", first)
			}
			bans := center.Bans()
			if len(bans) != 1 || !bans[0].CreatedAt.Equal(start) || !bans[0].ExpiresAt.Equal(start.Add(300*time.Second)) {
				t.Fatalf("default 300 second ban: %+v", bans)
			}
			// Distinct event and trace IDs ensure this hits client-level storm
			// suppression, rather than the transport retry deduplication path.
			now = start.Add(299 * time.Second)
			event.EventID, event.TraceID = "fixed-event-2", "fixed-trace-2"
			second := center.ReportEvent(event)
			if !second.Accepted || second.Banned || second.Reason != "ban TTL refreshed" || second.AlertID != first.AlertID {
				t.Fatalf("repeat inside five-minute window: %+v", second)
			}
			bans = center.Bans()
			if len(bans) != 1 || !bans[0].CreatedAt.Equal(start) || !bans[0].ExpiresAt.Equal(start.Add(599*time.Second)) || bans[0].TraceID != "fixed-trace-2" {
				t.Fatalf("TTL did not extend from latest event: %+v", bans)
			}
			alerts := center.Alerts()
			if len(alerts) != 1 || alerts[0].ID != first.AlertID || alerts[0].Count != 2 || !alerts[0].CreatedAt.Equal(start) || !alerts[0].UpdatedAt.Equal(now) {
				t.Fatalf("repeated client created a second alert: %+v", alerts)
			}
			for _, elapsed := range []time.Duration{300 * time.Second, 599*time.Second - time.Nanosecond} {
				now = start.Add(elapsed)
				if len(center.Bans()) != 1 {
					t.Fatalf("refreshed ban expired early at %s", elapsed)
				}
			}
			now = start.Add(599 * time.Second)
			if len(center.Bans()) != 0 {
				t.Fatal("refreshed ban remained at its exact expiry")
			}
		})
	}
}
