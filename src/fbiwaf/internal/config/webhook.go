package config

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Webhook controls asynchronous alert delivery. Values are deliberately bounded
// so configuration cannot create unbounded queues, retries, or request timeouts.
type Webhook struct {
	Enabled       bool   `json:"enabled"`
	URL           string `json:"url"`
	Secret        string `json:"secret"`
	QueueCapacity int    `json:"queue_capacity,omitempty"`
	TimeoutSec    int    `json:"timeout_sec,omitempty"`
	MaxRetries    int    `json:"max_retries"`
	// Empty event_types subscribes to all verdicts. Zero MaxRetries explicitly
	// disables retries; the standard default is three, after 1, 5 and 30 seconds.
	EventTypes          []string `json:"event_types,omitempty"`
	FailedQueueCapacity int      `json:"failed_queue_capacity,omitempty"`
}

// ValidateWebhook validates secret strength, destination syntax and resource
// bounds. DNS/IP policy is enforced again by the dispatcher at dial time.
func ValidateWebhook(w Webhook) error {
	if w.QueueCapacity < 0 || w.QueueCapacity > 10000 {
		return fmt.Errorf("webhook queue_capacity must be between 0 and 10000")
	}
	if w.TimeoutSec < 0 || w.TimeoutSec > 60 {
		return fmt.Errorf("webhook timeout_sec must be between 0 and 60")
	}
	if w.MaxRetries < 0 || w.MaxRetries > 3 {
		return fmt.Errorf("webhook max_retries must be between 0 and 3")
	}
	if w.FailedQueueCapacity < 0 || w.FailedQueueCapacity > 100000 {
		return fmt.Errorf("webhook failed_queue_capacity must be between 0 and 100000")
	}
	if len(w.EventTypes) > 3 {
		return fmt.Errorf("webhook event_types accepts at most 3 verdicts")
	}
	seen := map[string]bool{}
	for _, event := range w.EventTypes {
		if seen[event] {
			return fmt.Errorf("webhook event_types contains a duplicate verdict")
		}
		seen[event] = true
		switch event {
		case "ALLOW", "OBSERVE", "BLOCK":
		default:
			return fmt.Errorf("webhook event_types must contain ALLOW, OBSERVE or BLOCK")
		}
	}
	if !w.Enabled && w.URL == "" && w.Secret == "" {
		return nil
	}
	if len(w.Secret) < 32 {
		return fmt.Errorf("webhook secret must be at least 32 bytes")
	}
	u, err := url.Parse(w.URL)
	if err != nil {
		return fmt.Errorf("invalid webhook URL")
	}
	if strings.TrimSpace(w.URL) != w.URL || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("webhook URL must be HTTPS without userinfo or fragment")
	}
	if p := u.Port(); p != "" {
		if _, err := net.LookupPort("tcp", p); err != nil {
			return fmt.Errorf("invalid webhook port")
		}
	}
	return nil
}
