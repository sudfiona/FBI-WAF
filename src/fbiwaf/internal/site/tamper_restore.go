package site

import (
	"sync"
)

// TrustedCopy holds an approved static response body for BT-WAF style
// zero-downtime auto-restore when upstream content tampering is detected.
type TrustedCopy struct {
	Hash        string
	ContentType string
	Body        []byte
}

// TamperRestoreStore keeps bounded in-memory trusted copies keyed by
// siteID + "\x00" + cleanPath so tampered responses can be transparently
// replaced with the approved clean copy.
type TamperRestoreStore struct {
	mu         sync.RWMutex
	copies     map[string]TrustedCopy
	totalBytes int
	maxBytes   int
}

const defaultMaxRestoreBytes = 32 << 20 // 32 MiB bounded cache

// NewTamperRestoreStore creates a bounded trusted-content cache.
func NewTamperRestoreStore() *TamperRestoreStore {
	return &TamperRestoreStore{
		copies:   make(map[string]TrustedCopy),
		maxBytes: defaultMaxRestoreBytes,
	}
}

func restoreKey(siteID, path string) string {
	return siteID + "\x00" + path
}

// Store saves an approved copy if within the cache memory budget.
func (s *TamperRestoreStore) Store(siteID, path, hash, contentType string, body []byte) bool {
	if s == nil || len(body) == 0 || len(body) > 4<<20 {
		return false
	}
	k := restoreKey(siteID, path)
	s.mu.Lock()
	defer s.mu.Unlock()
	prevLen := 0
	if prev, exists := s.copies[k]; exists {
		prevLen = len(prev.Body)
	}
	if s.totalBytes-prevLen+len(body) > s.maxBytes {
		return false
	}
	cp := make([]byte, len(body))
	copy(cp, body)
	s.copies[k] = TrustedCopy{Hash: hash, ContentType: contentType, Body: cp}
	s.totalBytes = s.totalBytes - prevLen + len(cp)
	return true
}

// Lookup returns a defensive copy of the approved content if cached.
func (s *TamperRestoreStore) Lookup(siteID, path string) (TrustedCopy, bool) {
	if s == nil {
		return TrustedCopy{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ent, ok := s.copies[restoreKey(siteID, path)]
	if !ok {
		return TrustedCopy{}, false
	}
	out := TrustedCopy{
		Hash:        ent.Hash,
		ContentType: ent.ContentType,
		Body:        append([]byte(nil), ent.Body...),
	}
	return out, true
}

// Count returns how many trusted restoration snapshots are cached.
func (s *TamperRestoreStore) Count() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.copies)
}
