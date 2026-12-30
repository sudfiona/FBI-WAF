package bot

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

type stubResolver struct {
	ptrs  map[string][]string
	hosts map[string][]string
}

func (s stubResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	if v, ok := s.ptrs[addr]; ok {
		return v, nil
	}
	return nil, errors.New("nxdomain")
}

func (s stubResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if v, ok := s.hosts[host]; ok {
		return v, nil
	}
	return nil, errors.New("nxdomain")
}

func TestSpiderVerifierGenuineAndFake(t *testing.T) {
	sv := NewSpiderVerifier(SpiderPolicy{Enabled: true, Action: "block", CacheTTLSec: 600, LookupMS: 200})
	sv.SetResolver(stubResolver{
		ptrs: map[string][]string{
			"66.249.66.1":  {"crawl-66-249-66-1.googlebot.com."},
			"203.0.113.99": {"spoof.googlebot.com."},
			"198.51.100.7": {"random.example.net."},
		},
		hosts: map[string][]string{
			"crawl-66-249-66-1.googlebot.com": {"66.249.66.1"},
			"spoof.googlebot.com":             {"66.249.66.2"}, // forward mismatch!
		},
	})

	// 1. Genuine Googlebot passes rDNS + forward A check
	res, name := sv.Verify(context.Background(), netip.MustParseAddr("66.249.66.1"), "Mozilla/5.0 (compatible; Googlebot/2.1)")
	if res != SpiderVerified || name != "google" {
		t.Fatalf("expected verified google, got %v %q", res, name)
	}

	// 2. Spoofed PTR failing forward confirmation is flagged fake
	res, name = sv.Verify(context.Background(), netip.MustParseAddr("203.0.113.99"), "Mozilla/5.0 (compatible; Googlebot/2.1)")
	if res != SpiderFake || name != "google" {
		t.Fatalf("expected fake google, got %v %q", res, name)
	}

	// 3. Wrong domain PTR is flagged fake
	res, _ = sv.Verify(context.Background(), netip.MustParseAddr("198.51.100.7"), "Baiduspider+(+http://www.baidu.com/search/spider.htm)")
	if res != SpiderFake {
		t.Fatalf("expected fake baidu, got %v", res)
	}

	// 4. Ordinary browser UA is untouched
	res, _ = sv.Verify(context.Background(), netip.MustParseAddr("198.51.100.7"), "Mozilla/5.0 Chrome/130.0")
	if res != SpiderNotClaimed {
		t.Fatalf("expected not claimed, got %v", res)
	}

	st := sv.Stats()
	if st.VerifiedTotal != 1 || st.FakeTotal != 2 {
		t.Fatalf("unexpected stats: %+v", st)
	}
}
