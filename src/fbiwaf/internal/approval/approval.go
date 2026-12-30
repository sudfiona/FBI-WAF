package approval

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

// Status represents a dual-control governance request lifecycle state.
type Status string

const (
	StatusPending    Status = "pending"
	StatusApproved   Status = "approved"
	StatusRejected   Status = "rejected"
	StatusRolledBack Status = "rolled_back"
)

// Record tracks one high-risk change requiring review and full diff audit (closes G5).
type Record struct {
	ID          string         `json:"id"`
	Type        string         `json:"type"` // rule_change | site_change | config_change | acl_change
	Title       string         `json:"title"`
	Requester   string         `json:"requester"`
	Reason      string         `json:"reason"`
	Before      map[string]any `json:"before,omitempty"`
	After       map[string]any `json:"after,omitempty"`
	Status      Status         `json:"status"`
	CreatedAt   time.Time      `json:"created_at"`
	DecidedAt   *time.Time     `json:"decided_at,omitempty"`
	DecidedBy   string         `json:"decided_by,omitempty"`
	DecisionMsg string         `json:"decision_msg,omitempty"`
}

// Manager provides bounded, thread-safe dual-control change approvals.
type Manager struct {
	mu           sync.RWMutex
	records      []*Record
	byID         map[string]*Record
	maxRecords   int
	strictDual   bool
	nowFn        func() time.Time
}

// NewManager creates an approval workflow manager.
func NewManager(strictDual bool) *Manager {
	return &Manager{
		byID:       make(map[string]*Record),
		maxRecords: 1024,
		strictDual: strictDual,
		nowFn:      time.Now,
	}
}

// Submit opens a new pending approval record.
func (m *Manager) Submit(changeType, title, requester, reason string, before, after map[string]any) *Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := "apr_" + shortID()
	rec := &Record{
		ID:        id,
		Type:      changeType,
		Title:     title,
		Requester: requester,
		Reason:    reason,
		Before:    before,
		After:     after,
		Status:    StatusPending,
		CreatedAt: m.nowFn().UTC(),
	}
	m.records = append(m.records, rec)
	m.byID[id] = rec
	if len(m.records) > m.maxRecords {
		drop := m.records[0]
		m.records = m.records[1:]
		delete(m.byID, drop.ID)
	}
	cp := *rec
	return &cp
}

// Decide approves or rejects a pending record.
func (m *Manager) Decide(id, approver, msg string, approve bool) (*Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.byID[id]
	if !ok {
		return nil, errors.New("审批单不存在")
	}
	if rec.Status != StatusPending {
		return nil, errors.New("审批单已处理，不可重复操作")
	}
	if m.strictDual && approve && approver != "" && approver == rec.Requester {
		return nil, errors.New("双人复核模式禁止申请人自批")
	}
	now := m.nowFn().UTC()
	if approve {
		rec.Status = StatusApproved
	} else {
		rec.Status = StatusRejected
	}
	rec.DecidedAt = &now
	rec.DecidedBy = approver
	rec.DecisionMsg = msg
	cp := *rec
	return &cp, nil
}

// Rollback marks an approved change as rolled back.
func (m *Manager) Rollback(id, operator, msg string) (*Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.byID[id]
	if !ok {
		return nil, errors.New("审批单不存在")
	}
	if rec.Status != StatusApproved {
		return nil, errors.New("仅已通过的审批单可回滚")
	}
	now := m.nowFn().UTC()
	rec.Status = StatusRolledBack
	rec.DecidedAt = &now
	rec.DecidedBy = operator
	rec.DecisionMsg = msg
	cp := *rec
	return &cp, nil
}

// List returns records ordered newest first, optionally filtered by status.
func (m *Manager) List(status string) []Record {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Record, 0, len(m.records))
	for i := len(m.records) - 1; i >= 0; i-- {
		r := m.records[i]
		if status != "" && string(r.Status) != status {
			continue
		}
		out = append(out, *r)
	}
	return out
}

// PendingCount returns the number of records awaiting review.
func (m *Manager) PendingCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := 0
	for _, r := range m.records {
		if r.Status == StatusPending {
			n++
		}
	}
	return n
}

func shortID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
