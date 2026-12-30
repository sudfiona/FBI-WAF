package syslog

import (
	"net"
	"strings"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
)

func TestSyslogFormatStripsBodyAndDeliversUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()

	cfg := config.SyslogConfig{
		Enabled: true,
		Network: "udp",
		Address: pc.LocalAddr().String(),
		Format:  "json",
	}
	if err := config.ValidateSyslog(&cfg); err != nil {
		t.Fatalf("ValidateSyslog: %v", err)
	}

	ev := audit.Event{
		Time:     time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC),
		ID:       "trace-99",
		Site:     "demo",
		ClientIP: "198.51.100.1",
		Method:   "POST",
		URI:      "/login",
		Action:   "deny",
		RuleID:   "942100",
		ReqBody:  "SECRET_PASSWORD_BODY_MUST_NOT_LEAK",
		ResBody:  "SECRET_RESPONSE_BODY",
	}
	cef := FormatEvent(ev, config.SyslogConfig{Format: "cef"})
	if strings.Contains(cef, "SECRET_PASSWORD_BODY") || !strings.Contains(cef, "CEF:0|FBI-WAF|Gateway|") {
		t.Fatalf("unexpected CEF output: %s", cef)
	}

	sender := NewSender(cfg)
	defer sender.Close()
	sender.Emit(ev)

	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("UDP read failed: %v", err)
	}
	got := string(buf[:n])
	if strings.Contains(got, "SECRET_PASSWORD_BODY") || !strings.Contains(got, `"trace_id":"trace-99"`) {
		t.Fatalf("unexpected UDP syslog payload: %s", got)
	}
}
