package update

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"fbiwaf/internal/subscribe"
)

// record is one file of the installed version, as persisted in state.json.
type record struct {
	Kind   subscribe.Kind `json:"kind"`
	SHA256 string         `json:"sha256"`
	Size   int64          `json:"size"`
}

// historyEntry is one applied version. The contract exposes
// history: [{version, applied_at}], so the timestamp is stored per version
// rather than inferred from the version string.
type historyEntry struct {
	Version   string    `json:"version"`
	AppliedAt time.Time `json:"appliedAt"`
}

// state is the single commit point of the whole update procedure. It is
// written only after every file of the new version has been renamed into
// place, so its presence always describes a complete, verified version.
type state struct {
	Version         string            `json:"version"`
	PreviousVersion string            `json:"previousVersion,omitempty"`
	AppliedAt       time.Time         `json:"appliedAt"`
	History         []historyEntry    `json:"history"`
	Files           map[string]record `json:"files"`
	LastCheck       time.Time         `json:"lastCheck,omitempty"`
	LastError       string            `json:"lastError,omitempty"`
}

func newState() *state {
	return &state{Files: map[string]record{}}
}

// loadState reads state.json. A missing file means "nothing installed yet" and
// is not an error. A corrupt file *is* an error: silently starting over would
// lose the rollback history.
func loadState(root string) (*state, error) {
	b, err := os.ReadFile(statePath(root))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return newState(), nil
		}
		return nil, fmt.Errorf("读取 %s: %w", statePath(root), err)
	}
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("解析 %s: %w", statePath(root), err)
	}
	if st.Files == nil {
		st.Files = map[string]record{}
	}
	return &st, nil
}

// saveState writes state.json atomically and durably.
func saveState(root string, st *state) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化 state: %w", err)
	}
	b = append(b, '\n')
	return writeFileAtomic(statePath(root), b, 0o644)
}

// appendHistory adds v with its application time and caps the history to max.
func (st *state) appendHistory(v string, at time.Time, max int) {
	st.History = append(st.History, historyEntry{Version: v, AppliedAt: at})
	if max > 0 && len(st.History) > max {
		st.History = st.History[len(st.History)-max:]
	}
}

// previousOf returns the version that a rollback from st.Version would restore.
// It looks only at the history chain: PreviousVersion is informational (it
// records where a rollback came from) and must not become a rollback target,
// otherwise a rollback could be followed by an accidental roll-forward.
func (st *state) previousOf() (string, bool) {
	for i := len(st.History) - 1; i >= 0; i-- {
		if st.History[i].Version != st.Version {
			return st.History[i].Version, true
		}
	}
	return "", false
}
