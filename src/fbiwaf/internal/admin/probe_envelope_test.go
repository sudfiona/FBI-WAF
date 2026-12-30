package admin

import (
	"crypto/x509"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestProbeSingleEnvelopeRejectsUnknownAndMistypedIdentity(t *testing.T) {
	for _, suffix := range []string{"rasp", "hips"} {
		for _, tc := range []struct{ name, body string }{
			{"unknown_envelope_field", `{"probe_id":"probe-envelope","event":EVENT,"unexpected":true}`},
			{"mixed_flat_nested", `{"probe_id":"probe-envelope","event":EVENT,"risk_level":5}`},
			{"numeric_envelope_identity", `{"probe_id":123,"event":EVENT}`},
			{"object_envelope_identity", `{"probe_id":{},"event":EVENT}`},
			{"null_envelope_identity", `{"probe_id":null,"event":EVENT}`},
			{"numeric_flat_identity", `{"probe_id":123,FLAT}`},
			{"null_flat_identity", `{"probe_id":null,FLAT}`},
		} {
			t.Run(suffix+"/"+tc.name, func(t *testing.T) {
				s, rt := newV1Test(t)
				policy := rt.center.Policy("demo")
				policy.EnableHIPS, policy.EnableRASP = true, true
				if err := rt.center.SetPolicy("demo", policy); err != nil {
					t.Fatal(err)
				}
				u, _ := url.Parse("spiffe://fbiwaf/site/demo/probe/probe-envelope")
				cert := &x509.Certificate{URIs: []*url.URL{u}}
				assertEnvelope(t, requestV1(s, http.MethodPost, "/api/v1/rasp/heartbeat", `{"runtime":"fixture"}`, "", cert), 200)
				event := `"event_id":"envelope-one","trace_id":"trace-envelope","event_type":"file_write","hook_type":"file_write","risk_level":4`
				body := strings.ReplaceAll(tc.body, "EVENT", "{"+event+"}")
				body = strings.ReplaceAll(body, "FLAT", event)
				assertEnvelope(t, requestV1(s, http.MethodPost, "/api/v1/"+suffix+"/events", body, "", cert), 400)
				if len(rt.center.Alerts()) != 0 {
					t.Fatal("invalid transport envelope produced alert side effects")
				}
			})
		}
	}
}

func TestProbeSingleEnvelopeValidIdentityAndLegacyACK(t *testing.T) {
	for _, suffix := range []string{"rasp", "hips"} {
		for _, shape := range []string{"nested", "flat", "legacy"} {
			t.Run(suffix+"/"+shape, func(t *testing.T) {
				s, rt := newV1Test(t)
				policy := rt.center.Policy("demo")
				policy.EnableHIPS, policy.EnableRASP = true, true
				if err := rt.center.SetPolicy("demo", policy); err != nil {
					t.Fatal(err)
				}
				u, _ := url.Parse("spiffe://fbiwaf/site/demo/probe/probe-envelope")
				cert := &x509.Certificate{URIs: []*url.URL{u}}
				assertEnvelope(t, requestV1(s, http.MethodPost, "/api/v1/rasp/heartbeat", `{"runtime":"fixture"}`, "", cert), 200)
				event := `"event_id":"envelope-valid","trace_id":"trace-valid","event_type":"file_write","hook_type":"file_write","risk_level":4`
				body := "{" + event + "}"
				switch shape {
				case "nested":
					body = `{"probe_id":"probe-envelope","event":` + body + `}`
				case "flat":
					body = `{"probe_id":"probe-envelope",` + event + `}`
				}
				path := "/api/v1/" + suffix + "/events"
				w := requestV1(s, http.MethodPost, path, body, "", cert)
				assertEnvelope(t, w, 200)
				if !strings.Contains(w.Body.String(), `"event_id":"envelope-valid"`) || !strings.Contains(w.Body.String(), `"probe_id":"probe-envelope"`) {
					t.Fatal("ACK lost server-owned identity or event ID")
				}
				assertEnvelope(t, requestV1(s, http.MethodPost, path, body, "", cert), 200)
				if alerts := rt.center.Alerts(); len(alerts) != 1 || alerts[0].Count != 1 {
					t.Fatalf("valid retry was not deduplicated: %+v", alerts)
				}
				mismatch := strings.ReplaceAll(body, "probe-envelope", "other-probe")
				if shape != "legacy" {
					assertEnvelope(t, requestV1(s, http.MethodPost, path, mismatch, "", cert), 403)
				}
			})
		}
	}
}
