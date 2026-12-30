package probe

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDurableRestartRetryAndIdentityACK(t *testing.T) {
	p := makePKI(t)
	var correct atomic.Bool
	var requests atomic.Int32
	var id atomic.Value
	s := startServer(t, p, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/rasp/heartbeat" {
			json.NewEncoder(w).Encode(map[string]any{"code": 200, "data": map[string]any{"id": "probe1", "site_id": "site1"}})
			return
		}
		var e Event
		json.NewDecoder(r.Body).Decode(&e)
		requests.Add(1)
		if old := id.Load(); old != nil && old.(string) != e.EventID {
			t.Error("identity changed across retry")
		} else {
			id.Store(e.EventID)
		}
		ackID := "wrong"
		if correct.Load() {
			ackID = e.EventID
		}
		json.NewEncoder(w).Encode(map[string]any{"code": 200, "data": map[string]any{"accepted": true, "event_id": ackID}})
	})
	p.cfg.Endpoint = s.URL
	c, err := New(p.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Report(validEvent()); err != nil {
		t.Fatal(err)
	}
	closeClient(t, c)
	if c.Stats().Pending != 1 || c.Stats().Delivered != 0 {
		t.Fatal("mismatched ACK lost event", c.Stats())
	}
	correct.Store(true)
	restarted, err := New(p.cfg)
	if err != nil {
		t.Fatal(err)
	}
	closeClient(t, restarted)
	if restarted.Stats().Pending != 0 || restarted.Stats().Delivered != 1 || requests.Load() < 2 {
		t.Fatal(restarted.Stats(), requests.Load())
	}
}
func TestSpoolRecoveryCapsExpiryAndLock(t *testing.T) {
	cfg := Config{SpoolDir: filepath.Join(t.TempDir(), "spool"), SpoolMaxBytes: 4096, SpoolMaxCount: 1, Retention: time.Minute, MaxEventBytes: 1024}
	s, err := openSpool(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := openSpool(cfg); err == nil {
		unlockSpool(other.lock)
		t.Fatal("concurrent owner accepted")
	}
	e := validEvent()
	e.EventID = "evt-1"
	e.OccurredAt = time.Now().Unix()
	b, _ := json.Marshal(e)
	p := packet{route: "/rasp/events", id: e.EventID, created: e.OccurredAt, body: b}
	if err = s.add(p); err != nil {
		t.Fatal(err)
	}
	p.id = "evt-2"
	if !errors.Is(s.add(p), ErrQueueFull) {
		t.Fatal("count cap")
	}
	unlockSpool(s.lock)
	if err = os.WriteFile(filepath.Join(cfg.SpoolDir, "interrupted.tmp"), []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err = openSpool(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.items) != 1 || s.items[0].id != "evt-1" {
		t.Fatal(s.items)
	}
	if _, err = os.Stat(filepath.Join(cfg.SpoolDir, "interrupted.tmp")); !os.IsNotExist(err) {
		t.Fatal("incomplete temp survived")
	}
	unlockSpool(s.lock)
	cfg.Retention = time.Nanosecond
	s, err = openSpool(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer unlockSpool(s.lock)
	if len(s.items) != 0 || s.dropped != 1 {
		t.Fatal("expired event recovered", s.items)
	}
}
func TestRetryAfterBounds(t *testing.T) {
	now := time.Now()
	for value, want := range map[string]time.Duration{"2": 2 * time.Second, "999999999999": time.Minute, "-1": 0, "garbage": 0} {
		if got := parseRetryAfter(value, now); got != want {
			t.Fatal(value, got, want)
		}
	}
	if got := parseRetryAfter(now.Add(2*time.Minute).UTC().Format(http.TimeFormat), now); got != time.Minute {
		t.Fatal(got)
	}
}
func TestBatchPayloadBound(t *testing.T) {
	p := makePKI(t)
	var batches atomic.Int32
	s := startServer(t, p, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "heartbeat") {
			json.NewEncoder(w).Encode(map[string]any{"code": 200, "data": map[string]any{"id": "probe1", "site_id": "site1"}})
			return
		}
		if r.ContentLength > 900<<10 {
			t.Errorf("oversized request %d", r.ContentLength)
		}
		var in struct {
			Events []Event `json:"events"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			t.Error("invalid batch")
		}
		ids := []string{}
		for _, e := range in.Events {
			ids = append(ids, e.EventID)
		}
		batches.Add(1)
		json.NewEncoder(w).Encode(map[string]any{"code": 200, "data": map[string]any{"accepted_event_ids": ids}})
	})
	p.cfg.Endpoint = s.URL
	p.cfg.MaxEventBytes = 65536
	c, err := New(p.cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		e := validEvent()
		e.Statement = strings.Repeat("x", 20<<10)
		if err = c.Report(e); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for c.Stats().Pending > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	closeClient(t, c)
	if c.Stats().Delivered != 50 || batches.Load() < 2 {
		t.Fatal(c.Stats(), batches.Load())
	}
}
func TestHeartbeatOffDisablesReportAndBlock(t *testing.T) {
	p := makePKI(t)
	s := startServer(t, p, func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"code": 200, "data": map[string]any{"id": "probe1", "site_id": "site1", "mode": "off", "block_enabled": false}})
	})
	p.cfg.Endpoint = s.URL
	p.cfg.Mode = Block
	p.cfg.AllowRemoteBlock = true
	c, err := New(p.cfg)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for !c.remoteOff.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !c.remoteOff.Load() || c.canBlock() {
		t.Fatal("off mode was not honored")
	}
	if err := c.Report(validEvent()); err != nil {
		t.Fatal(err)
	}
	if c.Stats().Pending != 0 {
		t.Fatal(c.Stats())
	}
	closeClient(t, c)
}

func TestFileWriteDeserializeAndShellBasenames(t *testing.T) {
	for _, name := range []string{"/bin/bash", `C:\Windows\System32\cmd.exe`, `C:\pwsh.EXE`, "/usr/bin/zsh"} {
		if !shellName(name) {
			t.Fatal(name)
		}
	}
	c := &Client{cfg: Config{Mode: Block, MaxEventBytes: 8192}, queue: make(chan packet, 8)}
	file := filepath.Join(t.TempDir(), "never-written")
	if err := c.FileWrite(context.Background(), Assessment{High, "deny"}, file, []byte("x"), 0600); !errors.Is(err, ErrBlocked) {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("blocked write executed")
	}
	called := false
	if err := c.Deserialize(context.Background(), Assessment{High, "deny"}, []byte("secret"), func([]byte) error { called = true; return nil }); !errors.Is(err, ErrBlocked) || called {
		t.Fatal(err, called)
	}
	c.cfg.Mode = Observe
	if err := c.Deserialize(context.Background(), Assessment{High, "deny"}, []byte("secret"), func([]byte) error { called = true; return nil }); err != nil || !called {
		t.Fatal(err, called)
	}
}
func TestWatcherFailedEnqueuePreservesChangedBaseline(t *testing.T) {
	w, root := fixtureWatcher(t, true)
	file := filepath.Join(root, "a")
	os.WriteFile(file, []byte("old"), 0600)
	w.scan(context.Background(), fixtureOpen)
	os.WriteFile(file, []byte("new"), 0600)
	w.report = func(Event) error { return ErrQueueFull }
	if _, err := w.scan(context.Background(), fixtureOpen); !errors.Is(err, ErrQueueFull) {
		t.Fatal(err)
	}
	w.report = func(Event) error { return nil }
	events, err := w.scan(context.Background(), fixtureOpen)
	if err != nil || len(events) != 1 {
		t.Fatal(events, err)
	}
	events, err = w.scan(context.Background(), fixtureOpen)
	if err != nil || len(events) != 0 {
		t.Fatal(events, err)
	}
}
