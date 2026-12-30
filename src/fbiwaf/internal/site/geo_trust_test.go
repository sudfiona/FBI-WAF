package site

import (
	"fbiwaf/internal/fusion"
	"net/http/httptest"
	"testing"
)

func TestCountryHeaderRequiresTrustedPeer(t *testing.T) {
	for _, trusted := range []bool{false, true} {
		p := fusion.PlanPolicy()
		p.ObserveOnly = false
		p.AutoBanTTLSec = 0
		rt, calls, _ := gatewayFixture(t, &p, "block", "reverse_proxy", []byte("ok"))
		cfg := rt.Config()
		cfg.ACL.CountryBlock = []string{"ZZ"}
		if trusted {
			cfg.Server.TrustedProxies = []string{"192.0.2.0/24"}
		}
		if err := rt.ReloadChecked(cfg); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("GET", "http://test.local/", nil)
		req.RemoteAddr = "192.0.2.1:12345"
		req.Header.Set("CF-IPCountry", "ZZ")
		w := httptest.NewRecorder()
		rt.ServeHTTP(w, req)
		want, wantCalls := 200, 1
		if trusted {
			want, wantCalls = 403, 0
		}
		if w.Code != want || *calls != wantCalls {
			t.Fatalf("trusted=%v status=%d calls=%d", trusted, w.Code, *calls)
		}
		rt.Close()
	}
}
