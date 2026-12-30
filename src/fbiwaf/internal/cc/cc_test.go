package cc

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"
)

func mk() *Manager {
	return New(Config{RPS: 1, Burst: 1, Window: time.Second, AutoBan: 30 * time.Second,
		Challenge: time.Minute, Secret: []byte("test-secret")})
}

func solve(t *testing.T, ticket string) string {
	t.Helper()
	for i := 0; i <= 1000000; i++ {
		n := strconv.Itoa(i)
		s := sha256.Sum256([]byte(fmt.Sprintf("%s:%s", ticket, n)))
		if len(hex.EncodeToString(s[:])) >= ChallengeDifficulty && hex.EncodeToString(s[:])[:ChallengeDifficulty] == "000" {
			return n
		}
	}
	t.Fatal("no work solution")
	return ""
}

func TestBoundChallengeSolveAndBinding(t *testing.T) {
	m := mk()
	ip := netip.MustParseAddr("192.0.2.22")
	work := m.IssueChallenge(ip, "browser/1", "site-a|a.local")
	if _, _, ok := m.SolveChallenge(ip, "browser/1", "site-a|a.local", work, "-1"); ok {
		t.Fatal("incorrect work accepted")
	}
	pass, ttl, ok := m.SolveChallenge(ip, "browser/1", "site-a|a.local", work, solve(t, work))
	if !ok || ttl != time.Minute {
		t.Fatalf("valid solution rejected or bad ttl: ok=%v ttl=%s", ok, ttl)
	}
	for _, tc := range []struct {
		ip        netip.Addr
		ua, scope string
	}{
		{ip, "browser/1", "site-a|a.local"},
		{netip.MustParseAddr("192.0.2.23"), "browser/1", "site-a|a.local"},
		{ip, "browser/2", "site-a|a.local"},
		{ip, "browser/1", "site-b|b.local"},
	} {
		got := m.CheckClient(tc.ip, tc.ua, tc.scope, pass, true)
		if tc.ip == ip && tc.ua == "browser/1" && tc.scope == "site-a|a.local" {
			if got != ChallengePass {
				t.Fatalf("matching client did not pass: %v", got)
			}
		} else if got == ChallengePass {
			t.Fatalf("cross-bound clearance accepted: %+v", tc)
		}
	}
	bad := pass[:len(pass)-1] + map[bool]string{true: "0", false: "1"}[pass[len(pass)-1] != '0']
	if m.CheckClient(ip, "browser/1", "site-a|a.local", bad, true) == ChallengePass {
		t.Fatal("bad signature accepted")
	}
	if m.validBoundToken("pass", ip, "browser/1", "site-a|a.local", pass, time.Now().Add(2*time.Hour)) {
		t.Fatal("expired clearance accepted")
	}
}

func TestDefaultSecretNotShared(t *testing.T) {
	a, b := New(Config{}), New(Config{})
	ip := netip.MustParseAddr("198.51.100.7")
	tok := a.IssueToken(ip, "visitor")
	if b.validToken(ip.String(), tok, time.Now()) {
		t.Fatal("implicit default secret is shared")
	}
}

func TestLimitedThenTokenPasses(t *testing.T) {
	m := mk()
	ip := netip.MustParseAddr("203.0.113.7")
	// 前若干次允许，随后进入限速
	var limited bool
	for i := 0; i < 8; i++ {
		if m.Check(ip, "", false) == Limit {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("连续请求未被限速")
	}
	// 拿到令牌后必须放行（ChallengePass 或 Allow），不能被拦截
	tok := m.IssueToken(ip, "v1")
	// verified=true 才是站点层求解验证码后的真实调用形态（false 时管理器不做 HMAC 校验）
	v := m.Check(ip, tok, true)
	if v == Limit || v == Ban {
		t.Fatalf("持有效令牌仍被拦截: %v", v)
	}
}

func TestTokenBoundToIPAndSecret(t *testing.T) {
	m := mk()
	ip := netip.MustParseAddr("198.51.100.9")
	other := netip.MustParseAddr("198.51.100.10")
	tok := m.IssueToken(ip, "v1")

	// 换 IP 必须失效
	if m.validToken(other.String(), tok, time.Now()) {
		t.Fatal("令牌未绑定 IP")
	}
	// 篡改签名必须失效
	bad := tok[:len(tok)-1] + "A"
	if m.validToken(ip.String(), bad, time.Now()) {
		t.Fatal("篡改后的令牌仍有效")
	}
	// 过期必须失效
	if m.validToken(ip.String(), tok, time.Now().Add(2*time.Hour)) {
		t.Fatal("过期令牌仍有效")
	}
	// 正常令牌有效
	if !m.validToken(ip.String(), tok, time.Now()) {
		t.Fatal("有效令牌被判定为无效")
	}
}

func TestBanAndExpiry(t *testing.T) {
	m := mk()
	ip := netip.MustParseAddr("192.0.2.5")
	m.Ban(ip, 50*time.Millisecond)
	if v := m.Check(ip, "", false); v != Ban {
		t.Fatalf("封禁期间应返回 Ban，实际 %v", v)
	}
	time.Sleep(80 * time.Millisecond)
	if v := m.Check(ip, "", false); v == Ban {
		t.Fatal("封禁到期后未自动解封")
	}
}

func TestConcurrentCheck(t *testing.T) {
	m := mk()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			ip := netip.AddrFrom4([4]byte{10, 0, byte(n % 8), 1})
			for j := 0; j < 200; j++ {
				_ = m.Check(ip, "", false)
				if j%17 == 0 {
					_ = m.IssueToken(ip, "v")
				}
			}
		}(i)
	}
	wg.Wait()
	limited, banned, passed, tracked := m.Stats()
	if tracked <= 0 {
		t.Fatal("跟踪 IP 数为 0")
	}
	t.Logf("limited=%d banned=%d passed=%d tracked=%d", limited, banned, passed, tracked)
}
