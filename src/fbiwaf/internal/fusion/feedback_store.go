package fusion

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"fbiwaf/internal/ml"
)

// One immutable record atomically commits both the sanitized sample and its
// exact temporary allow rule. A failed archive must never grant an allow rule.
type feedbackRecord struct {
	Schema           int       `json:"schema"`
	Sample           Sample    `json:"sample"`
	Fingerprint      string    `json:"fingerprint"`
	AllowFingerprint string    `json:"allow_fingerprint,omitempty"`
	AllowUntil       time.Time `json:"allow_until,omitempty"`
}

func (c *Center) FeedbackStatus() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return map[string]any{"persistent": c.opts.FeedbackDir != "", "healthy": c.feedbackErr == nil && c.feedbackWriteErr == nil, "samples": len(c.samples), "capacity": c.opts.SampleCapacity, "training_executed": false, "power_loss_durable": c.opts.FeedbackDir != "" && runtime.GOOS != "windows" && c.feedbackSyncErr == nil, "directory_sync_failed": c.feedbackSyncErr != nil}
}

func (c *Center) loadFeedback() error {
	dir := c.opts.FeedbackDir
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("feedback directory must be a real directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var records []feedbackRecord
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		if len(records) >= c.opts.SampleCapacity {
			return errors.New("feedback archive exceeds capacity")
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
			return errors.New("invalid feedback record file")
		}
		f, err := os.Open(filepath.Join(dir, entry.Name()))
		if err != nil {
			return err
		}
		raw, readErr := io.ReadAll(io.LimitReader(f, (1<<20)+1))
		f.Close()
		if readErr != nil || len(raw) > 1<<20 {
			return errors.New("cannot read bounded feedback record")
		}
		var rec feedbackRecord
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rec); err != nil {
			return err
		}
		var extra any
		if dec.Decode(&extra) != io.EOF || rec.Schema != 1 || rec.Sample.ID+".json" != entry.Name() || len(rec.Fingerprint) != 64 || !validStoredSample(rec.Sample) {
			return errors.New("invalid feedback record")
		}
		if _, err := hex.DecodeString(rec.Fingerprint); err != nil {
			return errors.New("invalid feedback fingerprint")
		}
		if rec.AllowFingerprint != "" {
			if _, err := hex.DecodeString(rec.AllowFingerprint); err != nil || len(rec.AllowFingerprint) != 64 || rec.Sample.Label != "benign" || rec.AllowUntil.IsZero() {
				return errors.New("invalid archived allow rule")
			}
		}
		records = append(records, rec)
	}
	// Stage and validate every record before publishing any recovered allow.
	seen := map[string]Sample{}
	for _, rec := range records {
		if prior, ok := seen[rec.Fingerprint]; ok && (prior.Split != rec.Sample.Split || prior.Label != rec.Sample.Label) {
			return errors.New("conflicting archived sample labels or partitions")
		}
		seen[rec.Fingerprint] = rec.Sample
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].Sample.CreatedAt.Equal(records[j].Sample.CreatedAt) {
			return records[i].Sample.ID < records[j].Sample.ID
		}
		return records[i].Sample.CreatedAt.Before(records[j].Sample.CreatedAt)
	})
	for _, rec := range records {
		s := rec.Sample
		s.Context = sanitizeSample(s.Context)
		s.Fingerprint = rec.Fingerprint
		c.samples = append(c.samples, s)
		if rec.AllowFingerprint != "" && c.opts.Now().Before(rec.AllowUntil) {
			c.allows[rec.AllowFingerprint] = rec.AllowUntil
		}
	}
	return nil
}

func validStoredSample(s Sample) bool {
	return s.ID != "" && s.Context.SiteID != "" && s.Context.TraceID != "" &&
		(s.Label == "benign" || s.Label == "malicious" || s.Label == "uncertain") &&
		(s.Split == "train" || s.Split == "test" || s.Split == "review") &&
		(s.Label != "uncertain" || s.Split == "review") && !s.CreatedAt.IsZero()
}

func (c *Center) addFeedbackLocked(req HTTPContext, label, attackType, origin, split, alertID, operator, remark, allowFP string, until time.Time) (Sample, error) {
	if c.feedbackErr != nil {
		return Sample{}, errors.New("feedback archive unavailable; repair archive before accepting labels")
	}
	if req.SiteID == "" || req.TraceID == "" || len(req.SiteID) > 128 || len(req.TraceID) > 128 || len(origin) > 256 || len(operator) > 256 || len(attackType) > 128 || len(remark) > 2048 {
		return Sample{}, errors.New("invalid sample identity or metadata")
	}
	fp := requestFingerprint(req)
	if allowFP != "" {
		// Request captures may be body-capped. Retain the original full input
		// hash for label separation as well as exact temporary allow matching.
		fp = allowFP
	}
	for _, s := range c.samples {
		if s.Fingerprint == fp {
			if s.Split != split || s.Label != label {
				return Sample{}, fmt.Errorf("sample already assigned to %s; train/test separation required", s.Split)
			}
			if allowFP != "" {
				// A previous manual training sample does not commit this alert's
				// temporary allow. Archive a distinct transaction for this label.
				continue
			}
			s.Context = cloneContext(s.Context)
			return s, nil
		}
	}
	if len(c.samples) >= c.opts.SampleCapacity {
		return Sample{}, errors.New("feedback capacity reached; export and archive before adding samples")
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return Sample{}, err
	}
	s := Sample{ID: "sample-" + hex.EncodeToString(id[:]), AlertID: alertID, Context: sanitizeSample(req), Label: label, AttackType: attackType, Origin: origin, Split: split, CreatedAt: c.opts.Now(), Fingerprint: fp, Operator: operator, Remark: remark}
	if s.Context.BodyTruncated {
		return Sample{}, errors.New("sanitized request body exceeds feedback capture budget")
	}
	if input := feedbackInput(s.Context); strings.TrimSpace(input) == "" || len(input) > 65536 {
		return Sample{}, errors.New("sanitized model input must contain 1..65536 bytes")
	}
	if c.opts.FeedbackDir != "" {
		rec := feedbackRecord{Schema: 1, Sample: s, Fingerprint: fp, AllowFingerprint: allowFP, AllowUntil: until}
		// Callers hold feedbackMu throughout. Detection and policy operations
		// must continue even if the filesystem stalls during fsync.
		var committed bool
		err := func() error {
			c.mu.Unlock()
			defer c.mu.Lock()
			var e error
			committed, e = writeFeedback(c.opts.FeedbackDir, rec)
			return e
		}()
		if err != nil && !committed {
			c.feedbackWriteErr = err
			return Sample{}, fmt.Errorf("archive feedback: %w", err)
		}
		c.feedbackWriteErr = nil
		// Rename is the commit point: a post-rename fsync error cannot be
		// presented as a rejected label that unexpectedly activates on restart.
		// Keep the committed result, and expose uncertain power-loss durability.
		if err != nil {
			c.feedbackSyncErr = err
		}
	}
	c.samples = append(c.samples, s)
	s.Context = cloneContext(s.Context)
	return s, nil
}

var syncFeedbackDirectory = syncFeedbackDir

func writeFeedback(dir string, rec feedbackRecord) (bool, error) {
	raw, err := json.Marshal(rec)
	if err != nil {
		return false, err
	}
	if len(raw) > 1<<20 {
		return false, errors.New("feedback record exceeds 1 MiB")
	}
	f, err := os.CreateTemp(dir, ".feedback-*")
	if err != nil {
		return false, err
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(raw)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return false, err
	}
	if closeErr != nil {
		return false, closeErr
	}
	if err = os.Rename(name, filepath.Join(dir, rec.Sample.ID+".json")); err != nil {
		return false, err
	}
	return true, syncFeedbackDirectory(dir)
}

// ExportFeedback creates modeltool input without inventing eval data or labels.
// Missed attacks are strictly held out as malicious regression examples.
func (c *Center) ExportFeedback(version, provenance, license string, synthetic bool) (ml.Dataset, error) {
	d := ml.Dataset{Version: version, Provenance: provenance, License: license, Synthetic: synthetic, Samples: []ml.Sample{}}
	seen := map[string]ml.Sample{}
	for _, s := range c.Samples() {
		if s.Label == "uncertain" || s.Split == "review" {
			continue
		}
		split := s.Split
		if split == "test" {
			split = "regression"
			if s.Label != "malicious" {
				return d, errors.New("benign test samples require explicit eval curation")
			}
		}
		input := feedbackInput(s.Context)
		fp := ml.Fingerprint(input)
		row := ml.Sample{Input: input, Label: s.Label, Split: split, Group: "feedback-" + fp, Source: s.Origin + ":" + s.ID}
		if prev, ok := seen[fp]; ok {
			if prev.Split != split || prev.Label != s.Label {
				return d, errors.New("sanitized feedback conflicts across labels or partitions")
			}
			// A normalized fingerprint may combine different input spellings or
			// exact-request identities. Select the representative before sorting;
			// first-seen selection would still depend on live/archive order.
			if row.Input < prev.Input || row.Input == prev.Input && row.Source < prev.Source {
				seen[fp] = row
			}
			continue
		}
		seen[fp] = row
	}
	for _, row := range seen {
		d.Samples = append(d.Samples, row)
	}
	// Stable ordering keeps dataset hashes reproducible across archive reloads,
	// including records created under a fixed clock with identical timestamps.
	splitRank := func(split string) int {
		switch split {
		case "train":
			return 0
		case "eval":
			return 1
		default: // regression is held out after ordinary training/eval data.
			return 2
		}
	}
	sort.Slice(d.Samples, func(i, j int) bool {
		if splitRank(d.Samples[i].Split) != splitRank(d.Samples[j].Split) {
			return splitRank(d.Samples[i].Split) < splitRank(d.Samples[j].Split)
		}
		if d.Samples[i].Group == d.Samples[j].Group {
			return d.Samples[i].Source < d.Samples[j].Source
		}
		return d.Samples[i].Group < d.Samples[j].Group
	})
	return d, ml.ValidateDataset(d)
}

func feedbackInput(req HTTPContext) string {
	return ml.RequestInput(req.URI, req.DecodedParams, req.RawBody)
}
