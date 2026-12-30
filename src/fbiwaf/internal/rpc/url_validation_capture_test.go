package rpc

import (
	"context"
	wafpb "fbiwaf/internal/pb"
	"fmt"
	"google.golang.org/protobuf/proto"
	"math"
	"net/url"
	"testing"
	"time"
)

func TestURLValidationCaptureContextWire(t *testing.T) {
	// Pinned ModSecurity 98f35453fc7e555bf7e2a1ed663e4b908bbada55:
	// validate_url_encoding.cc evaluates only bool; no TX capture data.
	contexts, calls, matchCount, finalCount := 0, 0, 0, 0
	defer func() {
		t.Logf("URL validation capture RPC: fixtures=6 contexts=%d mTLS_calls=%d MatchRules_evidences=%d DetectHTTP_evidences=%d", contexts, calls, matchCount, finalCount)
	}()
	for _, f := range []struct {
		name, input, op, transform, target string
		missing, direct, hit               bool
	}{
		{"invalid_pair", "%GG", "@validateUrlEncoding", "", "%GG", false, false, true},
		{"truncated_escape", "%", "@validateUrlEncoding", "", "%", false, false, true},
		{"valid_negation", "plain%20text", "!@validateUrlEncoding", "", "plain%20text", false, false, true},
		{"missing_negation", "%GG", "!@validateUrlEncoding", "", "%GG", true, false, false},
		{"binary_transformed", "00ff254747", "@validateUrlEncoding", ",t:hexDecode", "00ff254747", false, false, true},
		{"direct_invalid_guard", "%GG", "@validateUrlEncoding", "", "%GG", false, true, true},
	} {
		t.Run(f.name, func(t *testing.T) {
			rt, conn := eventWireClient(t, false)
			cfg := *rt.Config()
			cfg.Sites = append(cfg.Sites[:0:0], cfg.Sites...)
			p := rt.FusionPolicy("site-a")
			p.EnableSemantic, p.AutoBanTTLSec = false, 0
			cfg.Sites[0].Fusion = &p
			if err := rt.ReloadChecked(&cfg); err != nil {
				t.Fatal(err)
			}
			action := "pass,noscore,capture"
			if f.direct {
				action = "deny,status:403"
			}
			body := fmt.Sprintf(`SecRule ARGS:token "%s" "id:918280,phase:2,t:none%s,%s,severity:'CRITICAL'"`, f.op, f.transform, action)
			if !f.direct {
				transform := ""
				if f.transform != "" {
					transform = ",t:hexEncode"
				}
				body += fmt.Sprintf("\n"+`SecRule TX:0 "@streq %s" "id:918281,phase:2,t:none%s,deny,status:403,severity:'CRITICAL'"`, f.target, transform)
			}
			rt.Engine().Load(map[string]string{"url-validation.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for _, form := range []bool{false, true} {
				for i := 0; i < 3; i++ {
					token := "other=" + url.QueryEscape(f.input)
					if i == 1 && !f.missing {
						token += "&token=" + url.QueryEscape(f.input)
					}
					h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("url-validation-%s-%t-%d", f.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/url-validation//wire/%2e?keep=%2f+%20"}
					if form {
						h.Method = "POST"
						h.Headers = map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
						h.RawBody = []byte(token + "&keep=%2f+%20")
					} else {
						h.Uri += "&" + token
					}
					original := proto.Clone(h)
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					contexts++
					calls++
					matched, err := wafpb.NewRuleEngineServiceClient(conn).MatchRules(ctx, h)
					if err != nil {
						cancel()
						t.Fatal(err)
					}
					calls++
					final, err := wafpb.NewWafSchedulerServiceClient(conn).DetectHTTP(ctx, h)
					cancel()
					if err != nil {
						t.Fatal(err)
					}
					matchCount += len(matched.Evidences)
					finalCount += len(final.Evidences)
					block := f.direct && i == 1 && f.hit
					count := 0
					mv, fv := wafpb.Verdict_VERDICT_ALLOW, wafpb.Verdict_VERDICT_ALLOW
					score, confidence := 0.0, 0.0
					if block {
						count = 1
						mv, fv = wafpb.Verdict_VERDICT_OBSERVE, wafpb.Verdict_VERDICT_BLOCK
						score, confidence = .23, .92
					}
					if len(matched.Evidences) != count || len(final.Evidences) != count || matched.Verdict != mv || final.Verdict != fv || math.Abs(final.Score-score) > 1e-12 || matched.Confidence != confidence || final.BlockTtlSec != 0 {
						t.Errorf("form=%t transaction=%d MatchRules=%v DetectHTTP=%v want_count=%d score=%g", form, i, matched, final, count, score)
					}
					for _, es := range [][]*wafpb.Evidence{matched.Evidences, final.Evidences} {
						for _, e := range es {
							if e.Extra["rule_id"] != "918280" || e.Confidence != .92 || e.Source != wafpb.ModuleSource_MODULE_RULE_ENGINE {
								t.Errorf("unexpected evidence=%v", e)
							}
						}
					}
					if matched.TraceId != h.TraceId || final.TraceId != h.TraceId || final.SiteId != h.SiteId {
						t.Error("request identity changed")
					}
					if !proto.Equal(h, original) {
						t.Error("RPC mutated input")
					}
					if bans := rt.Fusion().Bans(); len(bans) != 0 {
						t.Errorf("unexpected bans=%+v", bans)
					}
				}
			}
		})
	}
}
