// Package probe provides explicit Go application hooks and bounded asynchronous
// mTLS reporting. It does not instrument other runtimes or patch standard APIs.
package probe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"regexp"
)

type Risk int

const (
	Info     Risk = 1
	Low      Risk = 2
	Medium   Risk = 3
	High     Risk = 4
	Critical Risk = 5
)

type Mode string

const (
	Observe Mode = "observe"
	Block   Mode = "block"
)

var (
	ErrBlocked   = errors.New("probe: operation blocked by explicit hook policy")
	ErrQueueFull = errors.New("probe: event queue full")
	ErrClosed    = errors.New("probe: reporter closed")
	ErrTooLarge  = errors.New("probe: event exceeds size limit")
	// ErrEventExpired is permanent for this event; never refresh its timestamp.
	ErrEventExpired = errors.New("probe: event timestamp outside retention window")
	identifier      = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	tracePattern    = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
)

// Event deliberately excludes raw request bodies, SQL arguments and credentials.
type Event struct {
	EventID         string `json:"event_id"`
	OccurredAt      int64  `json:"occurred_at"`
	ProbeID         string `json:"probe_id"`
	AppPID          string `json:"app_pid,omitempty"`
	Runtime         string `json:"runtime,omitempty"`
	ProcessName     string `json:"process_name,omitempty"`
	TraceID         string `json:"trace_id"`
	SiteID          string `json:"site_id"`
	ClientIP        string `json:"client_ip,omitempty"`
	RiskLevel       Risk   `json:"risk_level"`
	HookType        string `json:"hook_type,omitempty"`
	EventType       string `json:"event_type,omitempty"`
	Statement       string `json:"statement,omitempty"`
	Path            string `json:"path,omitempty"`
	IsMirrorTraffic bool   `json:"is_mirror_traffic"`
	ActionBlocked   bool   `json:"action_blocked"`
}

type Metadata struct {
	TraceID, ClientIP string
	Mirror            bool
}
type metadataKey struct{}

// WithRequest accepts metadata only from a source the embedding application has
// explicitly authenticated. Never feed arbitrary HTTP headers into this method.
func WithRequest(ctx context.Context, m Metadata) (context.Context, error) {
	if !tracePattern.MatchString(m.TraceID) {
		return nil, errors.New("probe: invalid trace ID")
	}
	if m.ClientIP != "" {
		ip, err := netip.ParseAddr(m.ClientIP)
		if err != nil {
			return nil, errors.New("probe: invalid client IP")
		}
		m.ClientIP = ip.Unmap().String()
	}
	return context.WithValue(ctx, metadataKey{}, m), nil
}

// FromHTTPRequest reads gateway headers only when the immediate socket peer is
// in an explicit trusted CIDR. The trusted gateway must overwrite these headers.
// X-Forwarded-For is never consulted. Untrusted peers receive a fresh trace ID.
func FromHTTPRequest(r *http.Request, trustedGateways []netip.Prefix) context.Context {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peer = r.RemoteAddr
	}
	ip, err := netip.ParseAddr(peer)
	m := Metadata{TraceID: newTrace("app-")}
	if err == nil {
		m.ClientIP = ip.Unmap().String()
		for _, prefix := range trustedGateways {
			if prefix.Contains(ip.Unmap()) {
				trace, client := r.Header.Get("X-Trace-ID"), r.Header.Get("X-FBIWAF-Client-IP")
				if tracePattern.MatchString(trace) {
					m.TraceID = trace
				}
				// A missing/invalid gateway client IP must not turn the gateway into an attacker.
				m.ClientIP = ""
				if c, e := netip.ParseAddr(client); e == nil {
					m.ClientIP = c.Unmap().String()
				}
				m.Mirror = r.Header.Get("X-FBIWAF-Observe-Only") == "true"
				break
			}
		}
	}
	ctx, _ := WithRequest(r.Context(), m)
	return ctx
}
func metadata(ctx context.Context) Metadata {
	if m, ok := ctx.Value(metadataKey{}).(Metadata); ok {
		return m
	}
	return Metadata{TraceID: newTrace("app-")}
}
func newTrace(prefix string) string {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic("probe: secure random unavailable")
	}
	return prefix + hex.EncodeToString(b[:])
}
