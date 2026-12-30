package rpc

import (
	"context"
	"fmt"
	"testing"
	"time"

	wafpb "fbiwaf/internal/pb"
)

// HTTPContext has no separate files map. Send the original MIME body over real
// mTLS and exercise the same multipart inspection view as the native gateway.
// These small bodies do not certify full uploads beyond the 8 MiB prefix.
func TestHTTPUploadFilenameWire(t *testing.T) {
	for _, tc := range []struct {
		name, disposition, match string
		block                    bool
	}{
		{"parent_slash", `filename="../unsafe.txt"`, "../unsafe.txt", true},
		{"parent_backslash", `filename="..\\unsafe.txt"`, `..\unsafe.txt`, true},
		{"nested_slash", `filename="a/../unsafe.txt"`, "a/../unsafe.txt", true},
		{"nested_backslash", `filename="a\\..\\unsafe.txt"`, `a\..\unsafe.txt`, true},
		{"directory_preserved", `filename="album/photo.png"`, "album/photo.png", true},
		{"utf8_extended_parent", `filename="fallback.png"; filename*=UTF-8''..%2F%E4%B8%AD%E6%96%87.txt`, "../中文.txt", true},
		{"normal_png", `filename="photo.png"`, "../unsafe.txt", false},
		{"normal_chinese", `filename="中文图片.png"`, "../unsafe.txt", false},
		{"normal_quoted", `filename="photo \"summer\".png"`, "../unsafe.txt", false},
		{"normal_extended_utf8", `filename*=UTF-8''%E4%B8%AD%E6%96%87.png`, "../unsafe.txt", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
			rt.Engine().Load(map[string]string{"upload.conf": fmt.Sprintf(`SecRule FILES_NAMES:upload "@streq %s" "id:918041,phase:2,deny,status:403,log,t:none,msg:'upload filename wire fixture',severity:'CRITICAL',setvar:tx.inbound_anomaly_score=+5"`, tc.match)})
			if errs := rt.Engine().Stats().Errors; len(errs) != 0 {
				t.Fatal(errs)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			for index, request := range []struct {
				path, disposition string
				block             bool
			}{
				{"/upload/filename", tc.disposition, tc.block},
				{"/upload/filename", `filename="recovery.png"`, false},
			} {
				body := []byte("--upload-rpc\r\nContent-Disposition: form-data; name=upload; filename=first.png\r\nContent-Type: image/png\r\n\r\n\x89PNG\x00first\r\n--upload-rpc\r\nContent-Disposition: form-data; name=upload; " + request.disposition + "\r\nContent-Type: image/png\r\n\r\n\x89PNG\x00payload\r\n--upload-rpc--\r\n")
				h := &wafpb.HTTPContext{SiteId: "site-a", TraceId: fmt.Sprintf("upload-%s-%d", tc.name, index), ClientIp: "192.0.2.94", Method: "POST", Uri: request.path, Headers: map[string]string{"Content-Type": `multipart/form-data; boundary="upload-rpc"`}, RawBody: body}
				alertsBefore := len(rt.Fusion().Alerts())
				matched, err := wafpb.NewRuleEngineServiceClient(conn).MatchRules(ctx, h)
				if err != nil {
					t.Fatal(err)
				}
				if len(rt.Fusion().Alerts()) != alertsBefore || len(rt.Fusion().Bans()) != 0 {
					t.Error("MatchRules produced enforcement state")
				}
				final, err := wafpb.NewWafSchedulerServiceClient(conn).DetectHTTP(ctx, h)
				if err != nil {
					t.Fatal(err)
				}
				wantCount, wantMatch, wantFinal := 0, wafpb.Verdict_VERDICT_ALLOW, wafpb.Verdict_VERDICT_ALLOW
				if request.block {
					wantCount, wantMatch, wantFinal = 1, wafpb.Verdict_VERDICT_OBSERVE, wafpb.Verdict_VERDICT_BLOCK
				}
				if len(matched.Evidences) != wantCount || len(final.Evidences) != wantCount || matched.Verdict != wantMatch || final.Verdict != wantFinal {
					t.Errorf("request %d: match=%v final=%v want_count=%d match_verdict=%v final_verdict=%v", index, matched, final, wantCount, wantMatch, wantFinal)
				}
				if request.block {
					if len(matched.Evidences) == 1 && (matched.Evidences[0].Extra["rule_id"] != "918041" || matched.Evidences[0].PayloadSnippet != tc.match) {
						t.Errorf("MatchRules lost filename rule identity/value: %v", matched)
					}
					if len(final.Evidences) == 1 && (final.Evidences[0].Extra["rule_id"] != "918041" || final.Evidences[0].PayloadSnippet != tc.match) {
						t.Errorf("DetectHTTP lost filename rule identity/value: %v", final)
					}
				} else if len(rt.Fusion().Alerts()) != alertsBefore {
					t.Error("normal upload produced an alert")
				}
				if final.TraceId != h.TraceId || final.SiteId != h.SiteId || final.BlockTtlSec != 0 || len(rt.Fusion().Bans()) != 0 {
					t.Errorf("upload request scope or IP-ban state changed: result=%v bans=%+v", final, rt.Fusion().Bans())
				}
			}
		})
	}
}
