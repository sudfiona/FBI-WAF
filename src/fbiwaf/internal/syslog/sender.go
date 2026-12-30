package syslog

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
)

// Stats reports Syslog forwarding counters.
type Stats struct {
	Enabled      bool   `json:"enabled"`
	Format       string `json:"format"`
	Address      string `json:"address"`
	SentTotal    int64  `json:"sent_total"`
	DroppedTotal int64  `json:"dropped_total"`
	ErrorTotal   int64  `json:"error_total"`
}

// Sender forwards sanitized security events to a remote Syslog receiver without Body fields (17C.14.3).
type Sender struct {
	mu      sync.RWMutex
	cfg     config.SyslogConfig
	ch        chan audit.Event
	done      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
	sent    atomic.Int64
	dropped atomic.Int64
	errors  atomic.Int64
}

// NewSender starts a bounded async Syslog sender.
func NewSender(cfg config.SyslogConfig) *Sender {
	s := &Sender{
		cfg:  normalizeCfg(cfg),
		ch:   make(chan audit.Event, 1024),
		done: make(chan struct{}),
	}
	s.wg.Add(1)
	go s.loop()
	return s
}

func normalizeCfg(c config.SyslogConfig) config.SyslogConfig {
	if strings.TrimSpace(c.Network) == "" {
		c.Network = "udp"
	}
	if strings.TrimSpace(c.Format) == "" {
		c.Format = "cef"
	}
	if c.Facility <= 0 {
		c.Facility = 16 // local0
	}
	if strings.TrimSpace(c.Tag) == "" {
		c.Tag = "fbi-waf"
	} else {
		c.Tag = strings.Map(func(r rune) rune {
			if r <= 0x20 || r >= 0x7f {
				return '_'
			}
			return r
		}, strings.TrimSpace(c.Tag))
	}
	return c
}

// UpdateConfig hot-reloads Syslog destination settings.
func (s *Sender) UpdateConfig(cfg config.SyslogConfig) {
	s.mu.Lock()
	s.cfg = normalizeCfg(cfg)
	s.mu.Unlock()
}

// Emit enqueues an audit event if Syslog forwarding is enabled (non-blocking; drops on full buffer).
func (s *Sender) Emit(ev audit.Event) {
	if s == nil {
		return
	}
	s.mu.RLock()
	enabled := s.cfg.Enabled
	s.mu.RUnlock()
	if !enabled {
		return
	}
	// Strip body fields immediately before queueing (17C.14.3 hard requirement).
	ev.ReqBody = ""
	ev.ResBody = ""
	select {
	case s.ch <- ev:
	default:
		s.dropped.Add(1)
	}
}

// Close stops the background sender cleanly (idempotent).
func (s *Sender) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		close(s.done)
	})
	s.wg.Wait()
}

// Stats returns live Syslog metrics.
func (s *Sender) Stats() Stats {
	if s == nil {
		return Stats{}
	}
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	return Stats{
		Enabled:      cfg.Enabled,
		Format:       cfg.Format,
		Address:      cfg.Address,
		SentTotal:    s.sent.Load(),
		DroppedTotal: s.dropped.Load(),
		ErrorTotal:   s.errors.Load(),
	}
}

func (s *Sender) loop() {
	defer s.wg.Done()
	for {
		select {
		case <-s.done:
			return
		case ev := <-s.ch:
			s.sendOne(ev)
		}
	}
}

func (s *Sender) sendOne(ev audit.Event) {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	if !cfg.Enabled || cfg.Address == "" {
		return
	}
	payload := FormatEvent(ev, cfg)
	conn, err := net.DialTimeout(cfg.Network, cfg.Address, 2*time.Second)
	if err != nil {
		s.errors.Add(1)
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Write([]byte(payload + "\n"))
	_ = conn.Close()
	if err != nil {
		s.errors.Add(1)
		return
	}
	s.sent.Add(1)
}

// FormatEvent serializes an audit event in RFC5424 CEF or JSON format, strictly excluding Body fields.
func FormatEvent(ev audit.Event, cfg config.SyslogConfig) string {
	cfg = normalizeCfg(cfg)
	pri := cfg.Facility*8 + 4 // warning severity
	ts := ev.Time
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	if strings.EqualFold(cfg.Format, "json") {
		sanitized := map[string]any{
			"ts":        ts.UTC().Format(time.RFC3339),
			"trace_id":  ev.ID,
			"site":      ev.Site,
			"client_ip": ev.ClientIP,
			"method":    ev.Method,
			"uri":       truncateStr(ev.URI, 512),
			"host":      ev.Host,
			"status":    ev.Status,
			"action":    ev.Action,
			"rule_id":   ev.RuleID,
			"score":     ev.Score,
			"msg":       truncateStr(ev.Msg, 256),
		}
		b, _ := json.Marshal(sanitized)
		return fmt.Sprintf("<%d>1 %s fbi-waf %s - - - %s", pri, ts.UTC().Format(time.RFC3339), cfg.Tag, string(b))
	}
	// CEF format (no ReqBody / ResBody / Cookie / Authorization).
	sev := 5
	if ev.Action == "deny" || ev.Action == "drop" {
		sev = 8
	}
	return fmt.Sprintf("<%d>1 %s fbi-waf %s - - - CEF:0|FBI-WAF|Gateway|%s|%s|%s|%d|src=%s dst=%s requestMethod=%s request=%s act=%s outcome=%d cs1=%s",
		pri,
		ts.UTC().Format(time.RFC3339),
		cfg.Tag,
		config.Version,
		cefEsc(ev.RuleID),
		cefEsc(truncateStr(ev.Msg, 128)),
		sev,
		cefEsc(ev.ClientIP),
		cefEsc(ev.Host),
		cefEsc(ev.Method),
		cefEsc(truncateStr(ev.URI, 256)),
		cefEsc(ev.Action),
		ev.Status,
		cefEsc(ev.ID),
	)
}

func cefEsc(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `|`, `\|`)
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "...[truncated]"
}
