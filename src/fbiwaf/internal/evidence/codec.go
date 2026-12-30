package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"
)

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

type unsignedEntry struct {
	Version  int       `json:"version"`
	Sequence uint64    `json:"sequence"`
	Time     time.Time `json:"time"`
	PrevHash string    `json:"prev_hash"`
	Record   Record    `json:"record"`
}

func entryHash(e Entry) (string, error) {
	b, err := json.Marshal(unsignedEntry{e.Version, e.Sequence, e.Time, e.PrevHash, e.Record})
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

func decode(line []byte) (Entry, error) {
	var e Entry
	if err := json.Unmarshal(line, &e); err != nil {
		return e, ErrCorrupt
	}
	canonical, err := json.Marshal(e)
	if err != nil || !bytes.Equal(canonical, line) {
		return e, ErrCorrupt
	}
	if e.Version != 1 || e.Time.IsZero() || !strings.HasSuffix(e.Time.Format(time.RFC3339Nano), "Z") {
		return e, ErrCorrupt
	}
	if err := validate(e.Record); err != nil {
		return e, ErrCorrupt
	}
	hash, err := entryHash(e)
	if err != nil || hash != e.Hash {
		return e, ErrCorrupt
	}
	return e, nil
}

// Restrict all strings to short machine codes. No URLs, query syntax, whitespace
// or header syntax are accepted. This is not a detector for deliberately encoded
// secrets; producers remain responsible for using generated metadata only.
func identifier(s string) bool {
	if len(s) > 160 {
		return false
	}
	lower := strings.ToLower(s)
	for _, prefix := range []string{"cookie:", "set-cookie:", "authorization:", "proxy-authorization:", "bearer:", "basic:"} {
		if strings.HasPrefix(lower, prefix) {
			return false
		}
	}
	for _, c := range s {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-_.:@", c) {
			continue
		}
		return false
	}
	return true
}

func unit(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v <= 1 }

func validate(r Record) error {
	if r.TraceID == "" || r.SiteID == "" || r.PolicyVersion == "" || r.EventType == "" || r.DurationNS < 0 || !unit(r.Score) || !unit(r.Confidence) {
		return ErrInvalidRecord
	}
	values := []string{r.TraceID, r.EventID, r.SpanID, r.TenantID, r.SiteID, r.NodeID, r.EventType, r.PolicyVersion, r.WAFVersion, r.RuleVersion, r.ModelVersion, r.IntelVersion, r.FinalAction, r.ExecutionResult, r.UpstreamResult, r.Status, r.ReasonCode, r.ConfigSource}
	if len(r.ExecutedModules) > 64 || len(r.EffectiveWeights) > 64 || len(r.Diagnostics) > 128 || len(r.ModuleResults) > 64 || len(r.NormalizationSteps) > 64 {
		return ErrInvalidRecord
	}
	values = append(values, r.ExecutedModules...)
	values = append(values, r.NormalizationSteps...)
	for k, v := range r.EffectiveWeights {
		if k == "" || !identifier(k) || !unit(v) {
			return ErrInvalidRecord
		}
	}
	for _, d := range r.Diagnostics {
		values = append(values, d.Module, d.Code, d.Status)
	}
	for _, m := range r.ModuleResults {
		values = append(values, m.Module, m.Status, m.Version, m.InputRef, m.InputHash, m.OutputHash)
		if !unit(m.Score) || !unit(m.Confidence) {
			return ErrInvalidRecord
		}
	}
	for _, s := range values {
		if !identifier(s) {
			return ErrInvalidRecord
		}
	}
	return nil
}

func normalizeOptions(o Options) (Options, error) {
	if o.MaxLookupEntries == 0 {
		o.MaxLookupEntries = 1024
	}
	if o.MaxLookupEntries < 1 || o.MaxLookupEntries > 1024 {
		return o, fmt.Errorf("evidence: invalid query result capacity")
	}
	if o.MaxIndexEntries == 0 {
		o.MaxIndexEntries = 4096
	}
	if o.MaxRecordBytes == 0 {
		o.MaxRecordBytes = 64 * 1024
	}
	if o.MaxFileBytes == 0 {
		o.MaxFileBytes = 256 * 1024 * 1024
	}
	if o.MaxIndexEntries < 1 || o.MaxIndexEntries > 1000000 || o.MaxRecordBytes < 256 || o.MaxRecordBytes > 16*1024*1024 || o.MaxFileBytes < 1 {
		return o, fmt.Errorf("evidence: invalid capacity options")
	}
	return o, nil
}
