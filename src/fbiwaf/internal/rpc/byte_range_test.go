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

func TestByteRangeContextWire(t *testing.T) {
	contexts, calls, matchCount, finalCount := 0, 0, 0, 0
	defer func() {
		t.Logf("byte range RPC: fixtures=6 contexts=%d mTLS_calls=%d MatchRules_evidences=%d DetectHTTP_evidences=%d", contexts, calls, matchCount, finalCount)
	}()
	for _, f := range []struct {
		name, input, op   string
		missing, bad, hit bool
	}{
		{"spaced_binary_allowed", "00414243ff", "@validateByteRange 0, 65 - 67 ,255", false, false, false},
		{"outside_byte", "44", "@validateByteRange 0, 65 - 67 ,255", false, false, true},
		{"negated_allowed", "41", "!@validateByteRange 0, 65 - 67 ,255", false, false, true},
		{"empty_value", "", "@validateByteRange 0, 65 - 67 ,255", false, false, false},
		{"missing_negation", "41", "!@validateByteRange 0, 65 - 67 ,255", true, false, false},
		{"invalid_child_chain", "41", "@validateByteRange 65,bad", false, true, false},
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
			body := fmt.Sprintf(`SecRule ARGS:token "%s" "id:918290,phase:2,t:none,t:hexDecode,deny,status:403,severity:'CRITICAL'"`, f.op)
			if f.bad {
				body = `SecRule ARGS:token "@streq A" "id:918290,phase:2,t:none,t:hexDecode,deny,status:403,setvar:tx.leaked=1,chain,severity:'CRITICAL'"` + "\n" +
					`SecRule ARGS:token "@validateByteRange 65,bad" "t:none,t:hexDecode,chain"` + "\n" +
					`SecRule ARGS:token "@streq A" "t:none,t:hexDecode,setvar:tx.leaked=1"` + "\n" +
					`SecRule TX:leaked "@streq 1" "id:918291,phase:2,deny,status:403,severity:'CRITICAL'"` + "\n" +
					`SecRule ARGS:token "@streq D" "id:918292,phase:2,t:none,t:hexDecode,deny,status:403,severity:'CRITICAL'"`
			}
			rt.Engine().Load(map[string]string{"byte-range.conf": body})
			if errs := rt.Engine().Stats().Errors; (len(errs) > 0) != f.bad {
				t.Errorf("parse errors=%v bad_configuration=%t", errs, f.bad)
			}
			for _, form := range []bool{false, true} {
				for i := 0; i < 3; i++ {
					token := "other=" + url.QueryEscape(f.input)
					if i == 1 && !f.missing {
						token += "&token=" + url.QueryEscape(f.input)
					}
					if f.bad && i == 2 {
						token += "&token=44"
					}
					h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("byte-range-%s-%t-%d", f.name, form, i), ClientIp: "192.0.2.99", Method: "GET", Uri: "/byte-range//wire/%2e?keep=%2f+%20"}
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
					block := (i == 1 && f.hit) || (f.bad && i == 2)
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
							wantID := "918290"
							if f.bad {
								wantID = "918292"
							}
							if e.Extra["rule_id"] != wantID || e.Confidence != .92 || e.Source != wafpb.ModuleSource_MODULE_RULE_ENGINE {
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
