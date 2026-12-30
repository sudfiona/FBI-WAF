package admin

import (
	"sync"
	"time"
)

// failLimiter throttles repeated authentication failures per client address.
//
// It is a fixed window counter: `limit` failures inside `window` lock the key
// out until the window elapses. Successful authentication resets the counter so
// a legitimate operator cannot lock themselves out by fat-fingering a password.
type failLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	m      map[string]*failEntry
	swept  time.Time
}

type failEntry struct {
	count int
	start time.Time
}

func newFailLimiter(limit int, window time.Duration) *failLimiter {
	if limit <= 0 {
		limit = 10
	}
	if window <= 0 {
		window = time.Minute
	}
	return &failLimiter{
		limit:  limit,
		window: window,
		m:      make(map[string]*failEntry),
		swept:  time.Now(),
	}
}

// allow reports whether key may attempt authentication now.
func (l *failLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.gcLocked(now)
	e := l.m[key]
	if e == nil || now.Sub(e.start) >= l.window {
		return true
	}
	return e.count < l.limit
}

// fail records one failed authentication for key.
func (l *failLimiter) fail(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.gcLocked(now)
	e := l.m[key]
	if e == nil || now.Sub(e.start) >= l.window {
		l.m[key] = &failEntry{count: 1, start: now}
		return
	}
	if e.count < 1<<20 {
		e.count++
	}
}

// reset clears the counter, e.g. after a successful login.
func (l *failLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, key)
}

// gcLocked drops expired windows so a spoofed source-address flood cannot grow
// the map without bound. It runs at most once per window unless the map is
// already large.
func (l *failLimiter) gcLocked(now time.Time) {
	if len(l.m) == 0 {
		return
	}
	if len(l.m) < 4096 && now.Sub(l.swept) < l.window {
		return
	}
	l.swept = now
	for k, e := range l.m {
		if now.Sub(e.start) >= l.window {
			delete(l.m, k)
		}
	}
	if len(l.m) >= 1<<16 {
		l.m = make(map[string]*failEntry)
	}
}
