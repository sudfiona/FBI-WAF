package cc

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

func solveWithDiff(t *testing.T, ticket string, diff int) string {
	t.Helper()
	prefix := strings.Repeat("0", diff)
	for i := 0; i <= 2000000; i++ {
		n := strconv.Itoa(i)
		s := sha256.Sum256([]byte(fmt.Sprintf("%s:%s", ticket, n)))
		if strings.HasPrefix(hex.EncodeToString(s[:]), prefix) {
			return n
		}
	}
	t.Fatalf("no solution found for difficulty %d", diff)
	return ""
}

func TestSingleUseChallengeTicketAntiReplay(t *testing.T) {
	m := New(Config{RPS: 10, Burst: 10, Challenge: time.Minute, Secret: []byte("replay-test-secret")})
	ip := netip.MustParseAddr("198.51.100.42")
	ticket := m.IssueChallenge(ip, "ua/1", "s1|example.com")
	sol := solveWithDiff(t, ticket, ChallengeDifficulty)

	// First solve succeeds.
	tok, ttl, ok := m.SolveChallenge(ip, "ua/1", "s1|example.com", ticket, sol)
	if !ok || tok == "" || ttl != time.Minute {
		t.Fatalf("first solve should succeed: ok=%v ttl=%v", ok, ttl)
	}
	// Replay of the exact same ticket+solution MUST be rejected.
	if _, _, ok2 := m.SolveChallenge(ip, "ua/1", "s1|example.com", ticket, sol); ok2 {
		t.Fatal("replayed PoW ticket was accepted!")
	}
	if st := m.DetailedStats(); st.TicketReplayDenied != 1 {
		t.Fatalf("expected TicketReplayDenied=1, got %d", st.TicketReplayDenied)
	}
}

func TestAdaptiveDifficultyAndUnderAttackShield(t *testing.T) {
	m := New(Config{
		RPS:                1000,
		Burst:              1000,
		Challenge:          time.Minute,
		Secret:             []byte("adaptive-test-secret"),
		AdaptiveDifficulty: true,
		AutoUnderAttackRPS: 5,
	})
	if got := m.CurrentDifficulty(); got != 3 {
		t.Fatalf("baseline difficulty should be 3, got %d", got)
	}
	m.SetUnderAttack(true)
	if !m.UnderAttack() {
		t.Fatal("expected UnderAttack=true")
	}
	if got := m.CurrentDifficulty(); got < 4 {
		t.Fatalf("under-attack difficulty should scale >=4, got %d", got)
	}

	ip := netip.MustParseAddr("203.0.113.55")
	// Unverified client is immediately challenged under attack even below RPS.
	if v := m.CheckClient(ip, "browser/2", "s1|a.test", "", true); v != Limit {
		t.Fatalf("expected Limit under attack, got %v", v)
	}
	// Solve adaptive-difficulty v2 ticket and confirm clearance passes at wire speed.
	diff := m.CurrentDifficulty()
	ticket := m.IssueChallenge(ip, "browser/2", "s1|a.test")
	if !strings.HasPrefix(ticket, "v2.work.") {
		t.Fatalf("expected v2 adaptive ticket, got %q", ticket)
	}
	sol := solveWithDiff(t, ticket, diff)
	pass, _, ok := m.SolveChallenge(ip, "browser/2", "s1|a.test", ticket, sol)
	if !ok {
		t.Fatal("failed to solve v2 adaptive ticket")
	}
	if v := m.CheckClient(ip, "browser/2", "s1|a.test", pass, true); v != ChallengePass {
		t.Fatalf("verified browser should pass under attack, got %v", v)
	}
}

func TestSlowlorisConnLimitAndErrorFloodAndHotURIAndSubnet(t *testing.T) {
	m := New(Config{
		RPS:                 1000,
		Burst:               1000,
		AutoBan:             60 * time.Second,
		MaxBan:              600 * time.Second,
		EscalatingBan:       true,
		MaxConnsPerIP:       2,
		ErrorFloodThreshold: 3,
		HotURIRPS:           2,
		SubnetRPS:           4,
		StaticBypass:        true,
		Secret:              []byte("enterprise-cc-secret"),
	})

	// 1. Slowloris concurrent connection cap.
	ip1 := netip.MustParseAddr("192.0.2.10")
	if !m.AcquireConn(ip1) || !m.AcquireConn(ip1) {
		t.Fatal("first 2 concurrent conns should succeed")
	}
	if m.AcquireConn(ip1) {
		t.Fatal("3rd concurrent conn should be rejected")
	}
	m.ReleaseConn(ip1)
	if !m.AcquireConn(ip1) {
		t.Fatal("conn after release should succeed")
	}
	m.ReleaseConn(ip1)
	m.ReleaseConn(ip1)

	// 2. 404/403 scanner error-flood auto-ban.
	scanner := netip.MustParseAddr("192.0.2.20")
	for i := 0; i < 3; i++ {
		if m.RecordStatus(scanner, 404) {
			t.Fatalf("error %d should not ban yet", i+1)
		}
	}
	if !m.RecordStatus(scanner, 404) {
		t.Fatal("4th 404 should trigger error-flood auto-ban")
	}
	if !m.IsBanned(scanner) {
		t.Fatal("scanner IP should now be banned")
	}

	// 3. Hot-URI cache-busting detection (ignores random query strings).
	hotIP := netip.MustParseAddr("192.0.2.30")
	if m.CheckURI(hotIP, "/wp-login.php?r=1") != Allow || m.CheckURI(hotIP, "/wp-login.php?r=2") != Allow {
		t.Fatal("first 2 hot-URI hits should allow")
	}
	if m.CheckURI(hotIP, "/wp-login.php?r=3") != Limit {
		t.Fatal("3rd hot-URI hit with random query string should trigger Limit")
	}

	// 4. /24 subnet aggregation defeats distributed botnet across sibling IPs.
	var subnetHit bool
	for host := byte(1); host <= 10; host++ {
		botIP := netip.AddrFrom4([4]byte{198, 51, 100, host})
		if m.CheckClient(botIP, "bot", "s1|x.test", "", false) == Limit {
			subnetHit = true
			break
		}
	}
	if !subnetHit {
		t.Fatal("expected /24 subnet aggregation to limit distributed botnet")
	}

	// 5. Static asset helper.
	if !IsStaticPath("/assets/app.min.js?v=123") || !IsStaticPath("/img/logo.WEBP") {
		t.Fatal("expected static assets to be recognized")
	}
	if IsStaticPath("/api/login") || IsStaticPath("/index.php") {
		t.Fatal("dynamic paths must not be classified as static")
	}
}

func TestEscalatingBanDuration(t *testing.T) {
	m := New(Config{
		RPS:           1,
		Burst:         1,
		AutoBan:       10 * time.Second,
		MaxBan:        120 * time.Second,
		EscalatingBan: true,
		Secret:        []byte("escalate-secret"),
	})
	ip := netip.MustParseAddr("192.0.2.99")
	// Trigger offense #1 -> ~10s ban
	for i := 0; i < 4; i++ {
		m.Check(ip, "", false)
	}
	bans := m.ListBans()
	if len(bans) != 1 || bans[0].Offenses != 1 {
		t.Fatalf("expected 1 ban with offenses=1, got %+v", bans)
	}
	dur1 := time.Until(bans[0].Until)
	// Expire ban #1 without wiping offenses by manually adjusting until in shard.
	sh := &m.shards[shardIdx(ip.String())]
	sh.mu.Lock()
	sh.bans[ip.String()].until = time.Now().Add(-time.Second)
	sh.mu.Unlock()
	// Trigger offense #2 -> ~20s ban (2x escalation)
	for i := 0; i < 4; i++ {
		m.Check(ip, "", false)
	}
	bans2 := m.ListBans()
	if len(bans2) != 1 || bans2[0].Offenses != 2 {
		t.Fatalf("expected 1 ban with offenses=2, got %+v", bans2)
	}
	dur2 := time.Until(bans2[0].Until)
	if dur2 <= dur1+5*time.Second {
		t.Fatalf("expected 2nd offense ban (~20s) to exceed 1st (~10s): dur1=%v dur2=%v", dur1, dur2)
	}
}

func BenchmarkCCCheckParallel64Shards(b *testing.B) {
	m := New(Config{
		RPS:       100000,
		Burst:     100000,
		SubnetRPS: 500000,
		Secret:    []byte("bench-secret-key"),
	})
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		var i uint32
		for pb.Next() {
			i++
			ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
			_ = m.CheckClient(ip, "Mozilla/5.0", "s1|bench.local", "", true)
		}
	})
}
