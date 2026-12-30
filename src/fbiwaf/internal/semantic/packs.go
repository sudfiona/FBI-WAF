package semantic

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
)

// Pack represents a hot-loadable external semantic feature pack (closes G1).
// It matches both the subscribed feed schema (semantic-*.json) and custom packs.
type Pack struct {
	Name        string       `json:"name"`
	Version     string       `json:"version"`
	Description string       `json:"description,omitempty"`
	Families    []PackFamily `json:"families"`
}

// PackFamily defines one semantic detection family inside an external pack.
type PackFamily struct {
	ID       string   `json:"id"`
	ModuleID string   `json:"module_id,omitempty"` // canonical module id (sqli/xss/rce/...)
	Severity string   `json:"severity,omitempty"`  // LOW|MEDIUM|HIGH|CRITICAL
	Score    int      `json:"score,omitempty"`
	Message  string   `json:"message,omitempty"`
	Markers  []string `json:"markers"`
	Patterns []string `json:"patterns,omitempty"`
}

// PackInfo is a concise runtime status summary exposed to the console.
type PackInfo struct {
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	Description string   `json:"description,omitempty"`
	Families    []string `json:"families"`
	MarkerCount int      `json:"marker_count"`
}

type compiledPackFamily struct {
	packName string
	id       string
	moduleID string
	severity string
	score    int
	msg      string
	markers  []string
	regexes  []*regexp.Regexp
}

type packRegistry struct {
	infos    []PackInfo
	families []compiledPackFamily
}

var activePackRegistry atomic.Pointer[packRegistry]

// SetPacks compiles and atomically activates external semantic packs.
// Passing an empty slice clears all externally loaded packs.
func SetPacks(packs []Pack) error {
	if len(packs) == 0 {
		activePackRegistry.Store(nil)
		return nil
	}
	reg := &packRegistry{
		infos: make([]PackInfo, 0, len(packs)),
	}
	for _, p := range packs {
		name := strings.TrimSpace(p.Name)
		if name == "" {
			return fmt.Errorf("semantic pack missing name")
		}
		info := PackInfo{
			Name:        name,
			Version:     strings.TrimSpace(p.Version),
			Description: strings.TrimSpace(p.Description),
		}
		for _, fam := range p.Families {
			fid := strings.TrimSpace(fam.ID)
			if fid == "" {
				return fmt.Errorf("semantic pack %q has family with empty id", name)
			}
			var marks []string
			for _, m := range fam.Markers {
				lm := strings.ToLower(strings.TrimSpace(m))
				if lm != "" {
					marks = append(marks, lm)
				}
			}
			var res []*regexp.Regexp
			for _, pat := range fam.Patterns {
				pt := strings.TrimSpace(pat)
				if pt == "" {
					continue
				}
				re, err := regexp.Compile(pt)
				if err != nil {
					return fmt.Errorf("semantic pack %q family %q invalid pattern %q: %w", name, fid, pt, err)
				}
				res = append(res, re)
			}
			if len(marks) == 0 && len(res) == 0 {
				return fmt.Errorf("semantic pack %q family %q has neither markers nor patterns", name, fid)
			}
			score := fam.Score
			if score <= 0 {
				score = 6
			}
			sev := strings.ToUpper(strings.TrimSpace(fam.Severity))
			if sev == "" {
				sev = "HIGH"
			}
			modID := strings.TrimSpace(fam.ModuleID)
			if modID == "" {
				modID = CanonicalModuleID(fid)
			}
			msg := strings.TrimSpace(fam.Message)
			if msg == "" {
				msg = fmt.Sprintf("外部语义特征包命中 [%s/%s]", name, fid)
			}
			reg.families = append(reg.families, compiledPackFamily{
				packName: name,
				id:       fid,
				moduleID: modID,
				severity: sev,
				score:    score,
				msg:      msg,
				markers:  marks,
				regexes:  res,
			})
			info.Families = append(info.Families, fid)
			info.MarkerCount += len(marks) + len(res)
		}
		reg.infos = append(reg.infos, info)
	}
	activePackRegistry.Store(reg)
	return nil
}

// ClearPacks removes all externally loaded semantic packs.
func ClearPacks() {
	activePackRegistry.Store(nil)
}

// ActivePacks returns metadata for currently loaded external semantic packs.
func ActivePacks() []PackInfo {
	reg := activePackRegistry.Load()
	if reg == nil || len(reg.infos) == 0 {
		return []PackInfo{}
	}
	out := make([]PackInfo, len(reg.infos))
	copy(out, reg.infos)
	return out
}

// LoadPackFile parses a semantic pack JSON file (supporting both canonical Pack
// and legacy map-based feed schemas such as semantic-90-danger.json).
func LoadPackFile(path string) (Pack, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Pack{}, err
	}
	var p Pack
	if err := json.Unmarshal(raw, &p); err == nil && len(p.Families) > 0 {
		if p.Name == "" {
			p.Name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		}
		return p, nil
	}
	// Legacy feed compatibility: { "name": "...", "version": "...", "markers": { "family": ["tok1", ...] } }
	var legacy struct {
		Name        string              `json:"name"`
		Version     string              `json:"version"`
		Description string              `json:"description"`
		Markers     map[string][]string `json:"markers"`
		Families    map[string][]string `json:"families"`
	}
	if err := json.Unmarshal(raw, &legacy); err != nil {
		return Pack{}, fmt.Errorf("parse semantic pack %s: %w", path, err)
	}
	src := legacy.Markers
	if len(src) == 0 {
		src = legacy.Families
	}
	if len(src) == 0 {
		return Pack{}, fmt.Errorf("semantic pack %s contains no families or markers", path)
	}
	out := Pack{
		Name:        legacy.Name,
		Version:     legacy.Version,
		Description: legacy.Description,
	}
	if out.Name == "" {
		out.Name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	}
	keys := make([]string, 0, len(src))
	for k := range src {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out.Families = append(out.Families, PackFamily{
			ID:       k,
			ModuleID: CanonicalModuleID(k),
			Severity: "HIGH",
			Score:    6,
			Markers:  src[k],
		})
	}
	return out, nil
}

// LoadPacksDir scans a directory for semantic-*.json files and atomically loads them.
func LoadPacksDir(dir string) ([]PackInfo, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			ClearPacks()
			return []PackInfo{}, nil
		}
		return nil, err
	}
	var packs []Pack
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := strings.ToLower(e.Name())
		if !strings.HasSuffix(n, ".json") || !strings.Contains(n, "semantic") {
			continue
		}
		p, err := LoadPackFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		packs = append(packs, p)
	}
	if err := SetPacks(packs); err != nil {
		return nil, err
	}
	return ActivePacks(), nil
}

// runExternalPacks evaluates hot-loaded external semantic packs on the pre-lowercased text.
func runExternalPacks(raw, low string) []Finding {
	reg := activePackRegistry.Load()
	if reg == nil || len(reg.families) == 0 {
		return nil
	}
	var out []Finding
	for _, fam := range reg.families {
		matchedEvidence := ""
		if len(fam.markers) > 0 {
			for _, m := range fam.markers {
				if strings.Contains(low, m) {
					matchedEvidence = m
					break
				}
			}
			// If markers are defined and none hit, skip regexes (marker gate).
			if matchedEvidence == "" {
				continue
			}
		}
		if len(fam.regexes) > 0 {
			matchedEvidence = ""
			for _, re := range fam.regexes {
				if hit := re.FindString(raw); hit != "" {
					matchedEvidence = hit
					break
				}
			}
			if matchedEvidence == "" {
				continue
			}
		}
		out = append(out, Finding{
			Type:     fam.moduleID,
			Severity: fam.severity,
			Score:    fam.score,
			Msg:      fam.msg,
			Evidence: trimEvidence(matchedEvidence),
		})
	}
	return out
}
