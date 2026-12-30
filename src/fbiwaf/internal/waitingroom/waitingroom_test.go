package waitingroom

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"fbiwaf/internal/config"
)

func TestWaitingRoomFIFOAndActiveTimeoutPromotion(t *testing.T) {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	room := New("s1", config.WaitingRoomConfig{
		Enabled:              true,
		MaxActiveSessions:    1,
		ActiveTimeoutSec:     30,
		MaxQueueSize:         10,
		MaxWaitSec:           300,
		PerIPMaxSessions:     5,
		QueuePollIntervalSec: 3,
	}, []byte("test-secret"))
	room.SetClock(func() time.Time { return now })

	ip1 := netip.MustParseAddr("198.51.100.1")
	ip2 := netip.MustParseAddr("198.51.100.2")

	// User 1 is admitted immediately.
	r1 := room.Evaluate("/checkout", ip1, "UA-1", "")
	if r1.Decision != DecisionAdmitted || r1.SignedCookie == "" {
		t.Fatalf("expected user 1 admitted with cookie, got %+v", r1)
	}

	// User 2 is queued at position 1.
	r2 := room.Evaluate("/checkout", ip2, "UA-2", "")
	if r2.Decision != DecisionQueued || r2.Position != 1 || r2.SignedCookie == "" {
		t.Fatalf("expected user 2 queued at pos 1, got %+v", r2)
	}

	// Polling by user 1 must NOT renew active session lastActive (17C.2.3).
	now = now.Add(20 * time.Second)
	p1 := room.Poll("UA-1", r1.SignedCookie)
	if p1.Decision != DecisionAdmitted {
		t.Fatalf("expected user 1 still admitted at +20s, got %+v", p1)
	}

	// Advance past active_timeout_sec (30s total from initial business request).
	now = now.Add(15 * time.Second)
	p2 := room.Poll("UA-2", r2.SignedCookie)
	if p2.Decision != DecisionAdmitted {
		t.Fatalf("expected user 2 promoted after user 1 active timeout, got %+v", p2)
	}

	st := room.Stats()
	if st.ActiveCount != 1 || st.QueuedCount != 0 {
		t.Fatalf("unexpected stats after promotion: %+v", st)
	}
}

func TestWaitingRoomForgedCookieAndLimits(t *testing.T) {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	room := New("s1", config.WaitingRoomConfig{
		Enabled:              true,
		MaxActiveSessions:    1,
		ActiveTimeoutSec:     60,
		MaxQueueSize:         1,
		MaxWaitSec:           30,
		PerIPMaxSessions:     1,
		QueuePollIntervalSec: 2,
	}, []byte("secret-key"))
	room.SetClock(func() time.Time { return now })

	ip1 := netip.MustParseAddr("203.0.113.1")
	ip2 := netip.MustParseAddr("203.0.113.2")
	ip3 := netip.MustParseAddr("203.0.113.3")

	// Fill active slot.
	r1 := room.Evaluate("/shop", ip1, "UA-1", "")
	if r1.Decision != DecisionAdmitted {
		t.Fatalf("expected admitted, got %+v", r1)
	}

	// Forged cookie must be flagged and queued (not admitted).
	rf := room.Evaluate("/shop", ip2, "UA-2", "fake.signature")
	if !rf.Forged || rf.Decision != DecisionQueued {
		t.Fatalf("expected forged cookie to be flagged and queued, got %+v", rf)
	}
	if room.Stats().ForgedTotal != 1 {
		t.Fatalf("expected ForgedTotal=1, got %d", room.Stats().ForgedTotal)
	}

	// Queue is full (max_queue_size=1), so ip3 gets rejected_full (503).
	r3 := room.Evaluate("/shop", ip3, "UA-3", "")
	if r3.Decision != DecisionRejectedFull {
		t.Fatalf("expected queue full rejection, got %+v", r3)
	}

	// Advance past max_wait_sec (30s) -> queued ip2 times out.
	now = now.Add(35 * time.Second)
	rt := room.Evaluate("/shop", ip2, "UA-2", rf.SignedCookie)
	if rt.Decision != DecisionTimedOut {
		t.Fatalf("expected queued session timeout, got %+v", rt)
	}
	if room.Stats().TimeoutTotal < 1 {
		t.Fatalf("expected TimeoutTotal >= 1, got %+v", room.Stats())
	}

	// Per-IP max sessions = 1: a new session from ip1 evicts the old active session of ip1.
	r1New := room.Evaluate("/shop", ip1, "UA-1-new", "")
	if r1New.Decision != DecisionAdmitted {
		t.Fatalf("expected new session from same IP to evict old and admit, got %+v", r1New)
	}
	if room.Stats().ActiveCount != 1 {
		t.Fatalf("expected active count still 1 after per-IP eviction, got %+v", room.Stats())
	}

	// Enqueue one visitor and verify Drain releases queued visitors immediately.
	_ = room.Evaluate("/shop", ip2, "UA-2-drain", "")
	drained := room.Drain()
	if drained != 1 || room.Stats().QueuedCount != 0 || room.Stats().DrainedTotal != 1 {
		t.Fatalf("unexpected drain result: drained=%d stats=%+v", drained, room.Stats())
	}
}

func TestWaitingRoomResponsesHTMLAndJSON(t *testing.T) {
	res := Result{
		Decision:        DecisionQueued,
		Position:        5,
		QueueLen:        20,
		EstimatedWaitS:  15,
		PollIntervalSec: 3,
		SignedCookie:    "abc.def",
	}

	// Browser HTML response: self-contained, no external script URLs.
	reqHTML := httptest.NewRequest(http.MethodGet, "/sale", nil)
	reqHTML.Header.Set("Accept", "text/html")
	recHTML := httptest.NewRecorder()
	WriteQueueResponse(recHTML, reqHTML, res, "fbi_wr_session")
	if recHTML.Code != http.StatusOK {
		t.Fatalf("expected 200 for browser queue page, got %d", recHTML.Code)
	}
	body := recHTML.Body.String()
	if !strings.Contains(body, StatusPath) {
		t.Fatalf("expected queue page to poll %s", StatusPath)
	}
	if strings.Contains(body, "http://") || strings.Contains(body, "https://") {
		t.Fatalf("queue page must not reference external URLs")
	}

	// API/XHR JSON response: HTTP 429 with structured fields.
	reqJSON := httptest.NewRequest(http.MethodGet, "/api/order", nil)
	reqJSON.Header.Set("Accept", "application/json")
	recJSON := httptest.NewRecorder()
	WriteQueueResponse(recJSON, reqJSON, res, "fbi_wr_session")
	if recJSON.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for JSON queue response, got %d", recJSON.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(recJSON.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid JSON queue response: %v", err)
	}
	if int(payload["position"].(float64)) != 5 {
		t.Fatalf("expected position=5, got %v", payload)
	}
}

func TestWaitingRoomConcurrencyNeverExceedsMaxActive(t *testing.T) {
	const maxActive = 5
	room := New("s1", config.WaitingRoomConfig{
		Enabled:              true,
		MaxActiveSessions:    maxActive,
		ActiveTimeoutSec:     60,
		MaxQueueSize:         200,
		MaxWaitSec:           300,
		PerIPMaxSessions:     50,
		QueuePollIntervalSec: 2,
	}, []byte("concurrency-secret"))

	var wg sync.WaitGroup
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ip := netip.AddrFrom4([4]byte{198, 51, 100, byte(1 + idx%50)})
			res := room.Evaluate("/flash", ip, "UA", "")
			if res.SignedCookie != "" {
				_ = room.Poll("UA", res.SignedCookie)
			}
		}(i)
	}
	wg.Wait()

	st := room.Stats()
	if st.ActiveCount > maxActive || st.PeakActive > maxActive {
		t.Fatalf("active sessions exceeded max_active_sessions=%d: %+v", maxActive, st)
	}
}
