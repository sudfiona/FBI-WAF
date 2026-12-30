package probe

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// spool is owned by one reporter. Files are committed before Report succeeds;
// deletion happens only after a positive, identity-matched acknowledgement.
type spool struct {
	mu        sync.Mutex
	dir       string
	lock      *os.File
	items     []packet
	bytes     int64
	maxBytes  int64
	maxCount  int
	retention time.Duration
	maxEvent  int
	dropped   uint64
}
type diskPacket struct {
	Route   string          `json:"route"`
	ID      string          `json:"id"`
	Created int64           `json:"created"`
	Body    json.RawMessage `json:"body"`
}

func openSpool(cfg Config) (*spool, error) {
	if err := os.MkdirAll(cfg.SpoolDir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(cfg.SpoolDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("probe: spool must be a private directory, not a symlink")
	}
	if err := privateSpool(cfg.SpoolDir, info); err != nil {
		return nil, err
	}
	lock, err := lockSpool(filepath.Join(cfg.SpoolDir, ".lock"))
	if err != nil {
		return nil, err
	}
	s := &spool{dir: cfg.SpoolDir, lock: lock, maxBytes: cfg.SpoolMaxBytes, maxCount: cfg.SpoolMaxCount, retention: cfg.Retention, maxEvent: cfg.MaxEventBytes}
	if err := s.recover(); err != nil {
		unlockSpool(lock)
		return nil, err
	}
	return s, nil
}
func (s *spool) recover() error {
	d, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	defer d.Close()
	now := time.Now()
	for {
		names, e := d.Readdirnames(64)
		if e != nil && e != io.EOF {
			return e
		}
		for _, name := range names {
			if filepath.Ext(name) != ".json" && filepath.Ext(name) != ".tmp" {
				continue
			}
			path := filepath.Join(s.dir, name)
			info, err := os.Lstat(path)
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return errors.New("probe: non-regular spool entry")
			}
			if filepath.Ext(name) == ".tmp" {
				if err := os.Remove(path); err != nil {
					return err
				}
				continue
			}
			var p diskPacket
			valid := info.Size() <= int64(s.maxEvent+2048)
			if valid {
				b, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				valid = json.Unmarshal(b, &p) == nil
			}
			valid = valid && identifier.MatchString(p.ID) && name == p.ID+".json" && (p.Route == "/rasp/events" || p.Route == "/hips/events") && len(p.Body) <= s.maxEvent && p.Created > 0 && !now.Before(time.Unix(p.Created, 0)) && now.Sub(time.Unix(p.Created, 0)) < s.retention
			var event Event
			valid = valid && json.Unmarshal(p.Body, &event) == nil && event.EventID == p.ID && event.OccurredAt > 0
			if !valid || len(s.items) >= s.maxCount || s.bytes+info.Size() > s.maxBytes {
				if err := os.Remove(path); err != nil {
					return err
				}
				s.dropped++
				continue
			}
			s.items = append(s.items, packet{route: p.Route, body: p.Body, id: p.ID, created: p.Created, size: info.Size()})
			s.bytes += info.Size()
		}
		if e == io.EOF {
			break
		}
	}
	sort.Slice(s.items, func(i, j int) bool {
		if s.items[i].created == s.items[j].created {
			return s.items[i].id < s.items[j].id
		}
		return s.items[i].created < s.items[j].created
	})
	return syncSpoolDir(s.dir)
}
func (s *spool) add(p packet) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := json.Marshal(diskPacket{p.route, p.id, p.created, p.body})
	if err != nil {
		return err
	}
	if len(s.items) >= s.maxCount || s.bytes+int64(len(b)) > s.maxBytes {
		return ErrQueueFull
	}
	for _, old := range s.items {
		if old.id == p.id {
			var a, b Event
			if json.Unmarshal(old.body, &a) == nil && json.Unmarshal(p.body, &b) == nil && a == b {
				return nil
			}
			return errors.New("probe: duplicate local event ID with conflicting body")
		}
	}
	tmp := filepath.Join(s.dir, p.id+".tmp")
	final := filepath.Join(s.dir, p.id+".json")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		f.Close()
		if !ok {
			os.Remove(tmp)
		}
	}()
	if _, err = f.Write(b); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, final); err != nil {
		return err
	}
	if err = syncSpoolDir(s.dir); err != nil {
		os.Remove(final)
		return err
	}
	ok = true
	p.size = int64(len(b))
	s.items = append(s.items, p)
	s.bytes += p.size
	return nil
}
func (s *spool) has(id string, body []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.items {
		if p.id == id {
			var a, b Event
			return json.Unmarshal(p.body, &a) == nil && json.Unmarshal(body, &b) == nil && a == b
		}
	}
	return false
}
func (s *spool) remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, p := range s.items {
		if p.id == id {
			if err := os.Remove(filepath.Join(s.dir, id+".json")); err != nil && !os.IsNotExist(err) {
				return err
			}
			if err := syncSpoolDir(s.dir); err != nil {
				return err
			}
			s.bytes -= p.size
			s.items = append(s.items[:i], s.items[i+1:]...)
			return nil
		}
	}
	return nil
}
func (s *spool) snapshot() ([]packet, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]packet(nil), s.items...), s.dropped
}
