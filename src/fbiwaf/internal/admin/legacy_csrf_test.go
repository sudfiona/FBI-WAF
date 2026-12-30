package admin

import (
	"net/http/httptest"
	"testing"
)

func TestLegacyMutationRejectsCrossOriginButAllowsCLI(t *testing.T) {
	s, rt := newV1Test(t)
	// Exercise authentication/CSRF with an available embedded-only rule set.
	rt.cfg.Rules.Files = nil
	defer s.Close()
	for _, tc := range []struct {
		name, origin, fetch string
		want                int
	}{
		{name: "cross origin", origin: "https://evil.test", want: 403},
		{name: "fetch metadata", fetch: "cross-site", want: 403},
		{name: "cli", want: 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/api/rules/reload", nil)
			r.SetBasicAuth(rt.cfg.Admin.User, rt.cfg.Admin.Password)
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.fetch != "" {
				r.Header.Set("Sec-Fetch-Site", tc.fetch)
			}
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status=%d want=%d body=%s", w.Code, tc.want, w.Body.String())
			}
		})
	}
}
