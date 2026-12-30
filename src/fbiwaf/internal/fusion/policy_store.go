package fusion

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

const policyStoreLimit = 8 << 20
const policyStoreSites = 4096

type policyStore struct {
	dir  string
	head uint64
}
type policyRecord struct {
	Revision uint64 `json:"revision"`
	Policy   Policy `json:"policy"`
}
type policySnapshot struct {
	Format      int                     `json:"format"`
	Sequence    uint64                  `json:"sequence"`
	Policies    map[string]policyRecord `json:"policies"`
	Published   map[string]policyRecord `json:"published,omitempty"`
	ConfigSites []string                `json:"config_sites,omitempty"`
}
type policyEnvelope struct {
	Snapshot policySnapshot `json:"snapshot"`
	SHA256   string         `json:"sha256"`
}

// EnablePolicyStore explicitly enables controller-only persistence. The directory
// must be private, local and owned by one writer. Missing directories bootstrap a
// new controller; never discard a deployed directory to repair a revision error.
func (c *Center) EnablePolicyStore(dir string) error {
	c.policyMu.Lock()
	defer c.policyMu.Unlock()
	if dir == "" {
		return errors.New("policy state directory is required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	c.mu.RLock()
	store, remote := c.policyStore, len(c.remotePolicies)
	c.mu.RUnlock()
	if store != nil {
		if store.dir == abs {
			return c.PolicyStateError()
		}
		return errors.New("policy state directory cannot change without restart")
	}
	if remote != 0 {
		return errors.New("remote consumer cannot enable controller policy storage")
	}
	if err = os.MkdirAll(abs, 0700); err == nil {
		var snapshot policySnapshot
		snapshot, err = readPolicySnapshot(abs)
		if err == nil {
			c.mu.Lock()
			// Enabling after local policies have been served could reuse revisions.
			if c.policySequence != 0 {
				err = errors.New("enable policy storage before setting policies")
			} else {
				c.policyStore = &policyStore{dir: abs, head: snapshot.Sequence}
				c.policySequence = snapshot.Sequence
				c.policyPublished = snapshot.Published
				c.policyConfigSites = append([]string(nil), snapshot.ConfigSites...)
				c.policyRevisions = map[string]uint64{}
				for id, rec := range snapshot.Policies {
					c.policies[id] = rec.Policy.Clone()
					c.policyRevisions[id] = rec.Revision
				}
			}
			c.mu.Unlock()
		}
	}
	c.mu.Lock()
	c.policyStoreErr = err
	c.mu.Unlock()
	return err
}

func (c *Center) PolicyStateError() error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.policyStoreErr
}

// SetPolicies validates and commits all local updates together. Received remote
// snapshots remain authoritative. Filesystem IO holds policyMu only, so
// detections can continue using the previous complete snapshot.
func (c *Center) SetPolicies(updates map[string]Policy) error {
	c.policyMu.Lock()
	defer c.policyMu.Unlock()
	return c.setPolicies(updates, false)
}

// ReplacePolicies commits an exact local policy set, including removals, while
// preserving received remote snapshots. It is used to compensate a configuration
// publication that failed after disk rename.
func (c *Center) ReplacePolicies(updates map[string]Policy) error {
	c.policyMu.Lock()
	defer c.policyMu.Unlock()
	return c.setPolicies(updates, true)
}

func (c *Center) LocalPolicies() map[string]Policy {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make(map[string]Policy, len(c.policies))
	for id, p := range c.policies {
		out[id] = p.Clone()
	}
	return out
}

// ReplaceConfigPolicies reconciles configuration-owned policies without dropping
// explicit global policies or policies received by a remote consumer. Site IDs
// are persisted so a restart can still retire policies removed from the config.
func (c *Center) ReplaceConfigPolicies(updates map[string]Policy, siteIDs []string) error {
	c.policyMu.Lock()
	defer c.policyMu.Unlock()
	c.mu.RLock()
	next := make(map[string]Policy, len(c.policies))
	for id, p := range c.policies {
		next[id] = p.Clone()
	}
	for _, id := range c.policyConfigSites {
		if c.remotePolicies[id].Revision == 0 {
			delete(next, id)
		}
	}
	ownedIDs := make([]string, 0, len(updates))
	for id, p := range updates {
		if c.remotePolicies[id].Revision > 0 {
			continue
		}
		next[id] = p
		ownedIDs = append(ownedIDs, id)
	}
	c.mu.RUnlock()
	return c.setPolicies(next, true, siteIDs, ownedIDs)
}

func samePolicy(a, b Policy) bool {
	a, b = a.Clone(), b.Clone()
	a.Version, b.Version = "", ""
	return reflect.DeepEqual(a, b)
}

func (c *Center) setPolicies(updates map[string]Policy, replace bool, configured ...[]string) error {
	for id, p := range updates {
		if len(id) > 128 || strings.ContainsAny(id, "\x00\r\n") {
			return errors.New("invalid policy site identifier")
		}
		if err := p.Validate(); err != nil {
			return err
		}
	}
	c.mu.RLock()
	store, initErr := c.policyStore, c.policyStoreErr
	if store == nil && initErr != nil {
		c.mu.RUnlock()
		return initErr
	}
	snapshot := policySnapshot{Format: 1, Sequence: c.policySequence, Policies: map[string]policyRecord{}}
	for id, p := range c.policies {
		snapshot.Policies[id] = policyRecord{c.policyRevisions[id], p.Clone()}
	}
	remoteIDs := make(map[string]bool, len(c.remotePolicies))
	for id, state := range c.remotePolicies {
		// An expectation without a received snapshot still uses local fallback.
		if state.Revision > 0 {
			remoteIDs[id] = true
		}
	}
	snapshot.Published = clonePolicyRecords(c.policyPublished)
	snapshot.ConfigSites = append([]string(nil), c.policyConfigSites...)
	c.mu.RUnlock()
	metadataChanged := false
	if len(configured) != 0 {
		valid := map[string]bool{}
		for _, id := range configured[0] {
			if id == "" || len(id) > 128 || strings.ContainsAny(id, "\x00\r\n") {
				return errors.New("invalid configuration policy site identifier")
			}
			valid[id] = true
		}
		nextIDs := make([]string, 0, len(configured[1]))
		// Only explicit config policies are owned by config; nil Fusion may
		// still use an explicitly installed or remotely received policy.
		for _, id := range configured[1] {
			if valid[id] {
				nextIDs = append(nextIDs, id)
			}
		}
		sort.Strings(nextIDs)
		if len(nextIDs) > policyStoreSites {
			return errors.New("configuration policy state exceeds 4096 sites")
		}
		metadataChanged = strings.Join(snapshot.ConfigSites, "\x00") != strings.Join(nextIDs, "\x00")
		snapshot.ConfigSites = nextIDs
		for id := range snapshot.Published {
			if id != "" && !valid[id] {
				delete(snapshot.Published, id)
				metadataChanged = true
			}
		}
		if metadataChanged {
			if snapshot.Sequence == math.MaxUint64 {
				return errors.New("policy revision exhausted")
			}
			snapshot.Sequence++
		}
	}
	ids := make([]string, 0, len(updates))
	for id := range updates {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	changed := make([]string, 0, len(ids))
	if replace {
		removed := []string{}
		for id := range snapshot.Policies {
			if _, ok := updates[id]; !ok && !remoteIDs[id] {
				removed = append(removed, id)
			}
		}
		sort.Strings(removed)
		for _, id := range removed {
			if snapshot.Sequence == math.MaxUint64 {
				return errors.New("policy revision exhausted")
			}
			snapshot.Sequence++
			delete(snapshot.Policies, id)
			changed = append(changed, id)
		}
	}
	for _, id := range ids {
		if remoteIDs[id] {
			continue
		}
		p := updates[id].Clone()
		if rec, ok := snapshot.Policies[id]; ok && samePolicy(rec.Policy, p) {
			continue
		}
		if snapshot.Sequence == math.MaxUint64 {
			return errors.New("policy revision exhausted")
		}
		snapshot.Sequence++
		p.Version = strconv.FormatUint(snapshot.Sequence, 10)
		snapshot.Policies[id] = policyRecord{snapshot.Sequence, p}
		changed = append(changed, id)
	}
	if len(snapshot.Policies) > policyStoreSites {
		return errors.New("policy state exceeds 4096 sites")
	}
	committed := false
	var err error
	if store != nil {
		var disk policySnapshot
		disk, err = readPolicySnapshot(store.dir)
		if err == nil && disk.Sequence != store.head {
			err = errors.New("policy state changed or regressed outside this controller")
		}
		if err == nil && (len(changed) != 0 || metadataChanged) {
			committed, err = writePolicySnapshot(store.dir, snapshot)
		}
		if err != nil && !committed {
			c.mu.Lock()
			c.policyStoreErr = err
			c.mu.Unlock()
			return err
		}
	}
	if len(changed) == 0 && !metadataChanged {
		c.mu.Lock()
		c.policyStoreErr = nil
		c.mu.Unlock()
		return nil
	}
	c.mu.Lock()
	for _, id := range changed {
		if old, ok := c.policies[id]; ok {
			c.previous[id] = old
		}
		if _, ok := snapshot.Policies[id]; !ok {
			delete(c.policies, id)
			delete(c.policyRevisions, id)
			delete(c.previous, id)
			continue
		}
		rec := snapshot.Policies[id]
		c.policies[id] = rec.Policy.Clone()
		if c.policyRevisions == nil {
			c.policyRevisions = map[string]uint64{}
		}
		c.policyRevisions[id] = rec.Revision
	}
	c.policyPublished = snapshot.Published
	c.policyConfigSites = snapshot.ConfigSites
	c.policySequence = snapshot.Sequence
	if store != nil {
		store.head = snapshot.Sequence
	}
	c.policyStoreErr = err
	c.mu.Unlock()
	if err != nil {
		return fmt.Errorf("policy revision %d committed but directory durability failed: %w", snapshot.Sequence, err)
	}
	return nil
}

func policyFilename(seq uint64) string { return fmt.Sprintf("policy-%020d.json", seq) }

func readPolicySnapshot(dir string) (policySnapshot, error) {
	empty := policySnapshot{Format: 1, Policies: map[string]policyRecord{}}
	f, err := os.Open(dir)
	if err != nil {
		return empty, err
	}
	names, err := f.Readdirnames(129)
	_ = f.Close()
	if err != nil && err != io.EOF {
		return empty, err
	}
	if len(names) > 128 {
		return empty, errors.New("policy state directory exceeds 128 entries")
	}
	var seq uint64
	var selected string
	for _, name := range names {
		if strings.HasPrefix(name, ".policy-") {
			continue
		}
		if !strings.HasPrefix(name, "policy-") {
			return empty, fmt.Errorf("unexpected policy state entry %q", name)
		}
		n, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(name, "policy-"), ".json"), 10, 64)
		if err != nil || n == 0 || name != policyFilename(n) {
			return empty, errors.New("invalid policy snapshot filename")
		}
		if n > seq {
			seq = n
			selected = name
		}
	}
	if selected == "" {
		return empty, nil
	}
	path := filepath.Join(dir, selected)
	info, err := os.Lstat(path)
	if err != nil {
		return empty, err
	}
	if !info.Mode().IsRegular() || info.Size() > policyStoreLimit {
		return empty, errors.New("invalid or oversized policy snapshot")
	}
	f, err = os.Open(path)
	if err != nil {
		return empty, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, policyStoreLimit+1))
	_ = f.Close()
	if err != nil {
		return empty, err
	}
	if len(raw) > policyStoreLimit {
		return empty, errors.New("policy snapshot exceeds 8 MiB")
	}
	var env struct {
		Snapshot json.RawMessage `json:"snapshot"`
		SHA256   string          `json:"sha256"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&env); err != nil {
		return empty, err
	}
	if d.Decode(new(any)) != io.EOF {
		return empty, errors.New("trailing policy snapshot content")
	}
	sum := sha256.Sum256(env.Snapshot)
	var snapshot policySnapshot
	d = json.NewDecoder(bytes.NewReader(env.Snapshot))
	d.DisallowUnknownFields()
	if err = d.Decode(&snapshot); err != nil {
		return empty, err
	}
	if env.SHA256 != hex.EncodeToString(sum[:]) || snapshot.Format != 1 || snapshot.Sequence != seq || len(snapshot.Policies) > policyStoreSites || len(snapshot.Published) > policyStoreSites || len(snapshot.ConfigSites) > policyStoreSites {
		return empty, errors.New("invalid policy snapshot integrity or sequence")
	}
	for _, id := range snapshot.ConfigSites {
		if id == "" || len(id) > 128 || strings.ContainsAny(id, "\x00\r\n") {
			return empty, errors.New("invalid configuration policy site identifier")
		}
	}
	for _, records := range []map[string]policyRecord{snapshot.Policies, snapshot.Published} {
		for id, rec := range records {
			if len(id) > 128 || strings.ContainsAny(id, "\x00\r\n") || rec.Revision == 0 || rec.Revision > seq || rec.Policy.Version != strconv.FormatUint(rec.Revision, 10) {
				return empty, errors.New("invalid policy record revision")
			}
			if err := rec.Policy.Validate(); err != nil {
				return empty, err
			}
		}
	}
	return snapshot, nil
}

func clonePolicyRecords(in map[string]policyRecord) map[string]policyRecord {
	out := make(map[string]policyRecord, len(in))
	for id, rec := range in {
		out[id] = policyRecord{rec.Revision, rec.Policy.Clone()}
	}
	return out
}

var writePolicyState = writePolicySnapshotFile
var syncPolicyDirectory = syncPolicyDir

func writePolicySnapshot(dir string, snapshot policySnapshot) (bool, error) {
	return writePolicyState(dir, snapshot)
}

func writePolicySnapshotFile(dir string, snapshot policySnapshot) (bool, error) {
	canonical, err := json.Marshal(snapshot)
	if err != nil {
		return false, err
	}
	sum := sha256.Sum256(canonical)
	raw, err := json.Marshal(policyEnvelope{snapshot, hex.EncodeToString(sum[:])})
	if err != nil {
		return false, err
	}
	if len(raw) > policyStoreLimit {
		return false, errors.New("policy snapshot exceeds 8 MiB")
	}
	f, err := os.CreateTemp(dir, ".policy-*")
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
	target := filepath.Join(dir, policyFilename(snapshot.Sequence))
	if _, err = os.Lstat(target); !os.IsNotExist(err) {
		return false, errors.New("policy revision target already exists or is inaccessible")
	}
	if err = os.Rename(name, target); err != nil {
		return false, err
	}
	if err = syncPolicyDirectory(dir); err != nil {
		return true, err
	}
	// Keep the preceding snapshot for inspection, never as a recovery fallback.
	entries, _ := os.ReadDir(dir)
	var old []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "policy-") && strings.HasSuffix(e.Name(), ".json") {
			old = append(old, e.Name())
		}
	}
	sort.Strings(old)
	for len(old) > 2 {
		_ = os.Remove(filepath.Join(dir, old[0]))
		old = old[1:]
	}
	return true, nil
}
