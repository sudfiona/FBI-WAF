package cc

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// ChallengeDifficulty is the default browser PoW requirement (leading zero hex digits).
const ChallengeDifficulty = 3

// CheckClient accepts only clearance issued for this site/host and client.
// A clearance skips this rate counter only; explicit bans still take precedence.
func (m *Manager) CheckClient(ip netip.Addr, ua, scope, token string, enabled bool) Verdict {
	now := time.Now()
	p := m.params.Load()
	m.recordQPS(now, p)
	valid := enabled && m.validBoundTokenWithParams(p, "pass", ip, ua, scope, token, now)
	return m.checkKey(ip.Unmap().String(), ip, valid, now, true, p)
}

// ValidClearance reports whether token is a valid, unexpired browser clearance
// without mutating any rate counter (lock-free, used by 17C.3 rate limiter).
func (m *Manager) ValidClearance(ip netip.Addr, ua, scope, token string) bool {
	if token == "" {
		return false
	}
	return m.validBoundTokenWithParams(m.params.Load(), "pass", ip, ua, scope, token, time.Now())
}

// ObserveClient collects rate evidence without creating automatic bans. IPv6
// counters aggregate a /64; clearance remains bound to the original address.
// Only the final fusion decision may enforce this evidence.
func (m *Manager) ObserveClient(ip netip.Addr, ua, scope, token string, enabled bool) Verdict {
	now := time.Now()
	p := m.params.Load()
	ip = ip.Unmap()
	key := ip.String()
	if ip.Is6() {
		key = netip.PrefixFrom(ip, 64).Masked().String()
	}
	valid := enabled && m.validBoundTokenWithParams(p, "pass", ip, ua, scope, token, now)
	return m.checkKey(key, ip, valid, now, false, p)
}

// IssueChallenge creates a short-lived, single-use signed work ticket using
// the current adaptive difficulty (3 normally, 4-5 under flood).
func (m *Manager) IssueChallenge(ip netip.Addr, ua, scope string) string {
	return m.IssueChallengeWithDifficulty(ip, ua, scope, m.CurrentDifficulty())
}

// IssueChallengeWithDifficulty creates a work ticket bound to a specific difficulty (1..6).
func (m *Manager) IssueChallengeWithDifficulty(ip netip.Addr, ua, scope string, difficulty int) string {
	p := m.params.Load()
	if difficulty < 1 || difficulty > 6 {
		difficulty = ChallengeDifficulty
	}
	ttl := min(p.chalTTL, 90*time.Second)
	if ttl <= 0 {
		ttl = 90 * time.Second
	}
	until := time.Now().Add(ttl)
	if difficulty == ChallengeDifficulty {
		return m.boundTokenWithParams(p, "work", ip, ua, scope, until)
	}
	return m.boundWorkTokenV2(p, difficulty, ip, ua, scope, until)
}

// SolveChallenge exchanges single-use browser PoW work for a client-bound clearance.
// Tickets are strictly single-use: replaying the same solved ticket is rejected.
func (m *Manager) SolveChallenge(ip netip.Addr, ua, scope, ticket, solution string) (string, time.Duration, bool) {
	now := time.Now()
	p := m.params.Load()
	diff, nonce, expMs, ok := m.parseAndVerifyWorkTicket(p, ip, ua, scope, ticket, now)
	if !ok || len(solution) == 0 || len(solution) > 7 {
		return "", 0, false
	}
	n, err := strconv.Atoi(solution)
	if err != nil || n < 0 || n > 1000000 || strconv.Itoa(n) != solution {
		return "", 0, false
	}
	sum := sha256.Sum256([]byte(ticket + ":" + solution))
	if !hasLeadingZeroHex(sum[:], diff) {
		return "", 0, false
	}
	// Anti-replay: mark ticket nonce consumed atomically so a solved puzzle cannot be
	// replayed to mint unlimited clearances across parallel bot workers.
	if !m.consumeTicketNonce(nonce, expMs, now) {
		m.replayDenied.Add(1)
		return "", 0, false
	}
	return m.boundTokenWithParams(p, "pass", ip, ua, scope, now.Add(p.chalTTL)), p.chalTTL, true
}

func hasLeadingZeroHex(digest []byte, zeros int) bool {
	if zeros <= 0 {
		return true
	}
	fullBytes := zeros / 2
	if fullBytes > len(digest) {
		return false
	}
	for i := 0; i < fullBytes; i++ {
		if digest[i] != 0 {
			return false
		}
	}
	if zeros%2 == 1 {
		if fullBytes >= len(digest) || (digest[fullBytes]&0xF0) != 0 {
			return false
		}
	}
	return true
}

func (m *Manager) consumeTicketNonce(nonce string, expMs int64, now time.Time) bool {
	nowMs := now.UnixMilli()
	nowSec := nowMs / 1000
	sh := &m.ticketShards[ticketShardIdx(nonce)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if nowSec-sh.lastGC > 30 {
		for k, exp := range sh.used {
			if nowMs >= exp {
				delete(sh.used, k)
			}
		}
		sh.lastGC = nowSec
	}
	if _, already := sh.used[nonce]; already {
		return false
	}
	if len(sh.used) >= maxTicketsPerShard {
		for k, exp := range sh.used {
			if nowMs >= exp {
				delete(sh.used, k)
			}
		}
		if len(sh.used) >= maxTicketsPerShard {
			return false // fail-closed under ticket flood saturation
		}
	}
	sh.used[nonce] = expMs
	return true
}

func (m *Manager) boundToken(kind string, ip netip.Addr, ua, scope string, until time.Time) string {
	return m.boundTokenWithParams(m.params.Load(), kind, ip, ua, scope, until)
}

func (m *Manager) boundTokenWithParams(p *ccParams, kind string, ip netip.Addr, ua, scope string, until time.Time) string {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		panic("cc: secure random unavailable")
	}
	payload := fmt.Sprintf("v1.%s.%d.%x", kind, until.UnixMilli(), nonce)
	return payload + "." + boundMACWithSecret(p.secret, payload, ip, ua, scope)
}

func (m *Manager) boundWorkTokenV2(p *ccParams, difficulty int, ip netip.Addr, ua, scope string, until time.Time) string {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		panic("cc: secure random unavailable")
	}
	payload := fmt.Sprintf("v2.work.%d.%d.%x", difficulty, until.UnixMilli(), nonce)
	return payload + "." + boundMACWithSecret(p.secret, payload, ip, ua, scope)
}

func boundMACWithSecret(secret []byte, payload string, ip netip.Addr, ua, scope string) string {
	mac := hmac.New(sha256.New, secret)
	// Length prefixes make arbitrary host/UA bytes unambiguous.
	ipStr := ip.Unmap().String()
	fmt.Fprintf(mac, "cc-browser-v1|%d:%s|%d:%s|%d:%s|%s", len(scope), scope, len(ipStr), ipStr, len(ua), ua, payload)
	return hex.EncodeToString(mac.Sum(nil))
}

func (m *Manager) parseAndVerifyWorkTicket(p *ccParams, ip netip.Addr, ua, scope, token string, now time.Time) (diff int, nonce string, expMs int64, ok bool) {
	if !ip.IsValid() || scope == "" || len(token) > 256 {
		return 0, "", 0, false
	}
	parts := strings.Split(token, ".")
	switch len(parts) {
	case 5:
		// v1.work.<expMs>.<nonce32>.<mac64>
		if parts[0] != "v1" || parts[1] != "work" || len(parts[3]) != 32 || len(parts[4]) != 64 {
			return 0, "", 0, false
		}
		exp, err := strconv.ParseInt(parts[2], 10, 64)
		if err != nil || now.UnixMilli() >= exp {
			return 0, "", 0, false
		}
		payload := strings.Join(parts[:4], ".")
		if !hmac.Equal([]byte(parts[4]), []byte(boundMACWithSecret(p.secret, payload, ip, ua, scope))) {
			return 0, "", 0, false
		}
		return ChallengeDifficulty, parts[3], exp, true
	case 6:
		// v2.work.<diff>.<expMs>.<nonce32>.<mac64>
		if parts[0] != "v2" || parts[1] != "work" || len(parts[4]) != 32 || len(parts[5]) != 64 {
			return 0, "", 0, false
		}
		d, err := strconv.Atoi(parts[2])
		if err != nil || d < 1 || d > 6 {
			return 0, "", 0, false
		}
		exp, err := strconv.ParseInt(parts[3], 10, 64)
		if err != nil || now.UnixMilli() >= exp {
			return 0, "", 0, false
		}
		payload := strings.Join(parts[:5], ".")
		if !hmac.Equal([]byte(parts[5]), []byte(boundMACWithSecret(p.secret, payload, ip, ua, scope))) {
			return 0, "", 0, false
		}
		return d, parts[4], exp, true
	default:
		return 0, "", 0, false
	}
}

func (m *Manager) validBoundToken(kind string, ip netip.Addr, ua, scope, token string, now time.Time) bool {
	return m.validBoundTokenWithParams(m.params.Load(), kind, ip, ua, scope, token, now)
}

func (m *Manager) validBoundTokenWithParams(p *ccParams, kind string, ip netip.Addr, ua, scope, token string, now time.Time) bool {
	if !ip.IsValid() || scope == "" || len(token) > 256 {
		return false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 5 || parts[0] != "v1" || parts[1] != kind || len(parts[3]) != 32 || len(parts[4]) != 64 {
		return false
	}
	exp, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || now.UnixMilli() >= exp {
		return false
	}
	payload := strings.Join(parts[:4], ".")
	return hmac.Equal([]byte(parts[4]), []byte(boundMACWithSecret(p.secret, payload, ip, ua, scope)))
}
