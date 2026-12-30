package rpc

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	wafpb "fbiwaf/internal/pb"
)

func TestPathTransformContextWire(t *testing.T) {
	for _, fixture := range []struct {
		name, transform, input, canonical, miss string
		inputBlocks                             bool
	}{
		{"standard_unix", "normalizePath", "/docs//draft/../private/", "/docs/private/", "/docs/private", true},
		{"standard_windows", "normalizePathWin", `\docs\\draft\..\private\`, "/docs/private/", "/docs/private", true},
		{"british_unix", "normalisePath", "/docs//draft/../private/", "/docs/private/", "/docs/private", true},
		{"british_windows", "normalisePathWin", `\docs\\draft\..\private\`, "/docs/private/", "/docs/private", true},
		{"legacy_win32", "normalisePathWin32", `\docs\\draft\..\private\`, "/docs/private/", "/docs/private", true},
		{"relative", "normalizePath", "assets//draft/../private/", "assets/private/", "/assets/private/", true},
		{"leading_parent", "normalizePath", "../../draft/../private/", "../../private/", "private/", true},
		{"unix_backslash_literal", "normalisePath", `/docs\draft\..\private/`, "/docs/private/", "/docs/private", false},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			rt, conn := eventWireClient(t, false)
			cfg := *rt.Config()
			cfg.Sites = append(cfg.Sites[:0:0], cfg.Sites...)
			p := rt.FusionPolicy("site-a")
			p.EnableSemantic = false
			p.AutoBanTTLSec = 0
			cfg.Sites[0].Fusion = &p
			if err := rt.ReloadChecked(&cfg); err != nil {
				t.Fatal(err)
			}
			body := fmt.Sprintf(`SecRule ARGS:token "@streq %s" "id:918070,phase:2,t:none,t:%s,deny,status:403,log,msg:'path transform wire fixture',severity:'CRITICAL'"`, fixture.canonical, fixture.transform)
			rt.Engine().Load(map[string]string{"path-transform.conf": body})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			for i, tc := range []struct {
				name, value string
				block       bool
			}{
				{"near_miss", fixture.miss, false},
				{"canonical", fixture.canonical, true},
				{"transformed", fixture.input, fixture.inputBlocks},
				{"after_hit_near_miss", fixture.miss, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					token := strings.ReplaceAll(url.QueryEscape(tc.value), ".", "%2e")
					uri := "/path-transform//wire/%2e?token=" + token + "&keep=%2f+%20"
					h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("path-transform-%s-%d", fixture.name, i), ClientIp: "192.0.2.97", Method: "GET", Uri: uri}
					matched, err := wafpb.NewRuleEngineServiceClient(conn).MatchRules(ctx, h)
					if err != nil {
						t.Fatal(err)
					}
					final, err := wafpb.NewWafSchedulerServiceClient(conn).DetectHTTP(ctx, h)
					if err != nil {
						t.Fatal(err)
					}
					wantCount, wantMatch, wantFinal := 0, wafpb.Verdict_VERDICT_ALLOW, wafpb.Verdict_VERDICT_ALLOW
					if tc.block {
						wantCount, wantMatch, wantFinal = 1, wafpb.Verdict_VERDICT_OBSERVE, wafpb.Verdict_VERDICT_BLOCK
					}
					if len(matched.Evidences) != wantCount || matched.Verdict != wantMatch {
						t.Errorf("value=%q MatchRules: evidences=%d want=%d verdict=%v want=%v", tc.value, len(matched.Evidences), wantCount, matched.Verdict, wantMatch)
					}
					if len(final.Evidences) != wantCount || final.Verdict != wantFinal {
						t.Errorf("value=%q DetectHTTP: evidences=%d want=%d verdict=%v want=%v", tc.value, len(final.Evidences), wantCount, final.Verdict, wantFinal)
					}
					for _, result := range []struct {
						name      string
						evidences []*wafpb.Evidence
					}{{"MatchRules", matched.Evidences}, {"DetectHTTP", final.Evidences}} {
						for _, evidence := range result.evidences {
							if evidence.Extra["rule_id"] != "918070" {
								t.Errorf("%s normalized match lost deny rule identity: %v", result.name, evidence)
							}
						}
					}
					if bans := rt.Fusion().Bans(); len(bans) != 0 {
						t.Errorf("path transform fixture created IP bans: %+v", bans)
					}
				})
			}
		})
	}
}
