package update

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"strings"
	"time"

	"fbiwaf/internal/subscribe"
)

// Errors returned by the public API. Callers (the CLI, the admin HTTP layer)
// switch on these to choose a status code.
var (
	// ErrBusy means another update/rollback is already running. It is
	// returned immediately instead of queueing, so a burst of concurrent
	// invocations only ever produces one download.
	ErrBusy = errors.New("已有更新在进行中")
	// ErrNoRollback means there is no previous version to restore.
	ErrNoRollback = errors.New("没有可回滚的上一版本")
	// ErrNotConfigured means Options.Manifest is empty.
	ErrNotConfigured = errors.New("未配置订阅源地址")
	// ErrCandidateConflict means the staged candidate is absent, stale, modified, or cannot be applied without replacing an existing snapshot.
	ErrCandidateConflict = errors.New("候选冲突或已失效")
)

// Source is one subscription channel: a name for logs, the manifest address
// (http(s) URL, file:// URL or absolute path) and the optional Ed25519 key that
// signs that channel's manifests.
//
// A host program with several mirrors (primary plus disaster-recovery) passes
// them here; Update walks every source instead of stopping at the first one.
type Source struct {
	// Name is the operator-visible name used in per-source log lines. Empty
	// falls back to the URL.
	Name string
	// URL is the manifest address of this channel.
	URL string
	// PublicKey enables signature verification for this channel. Nil means
	// the channel is verified by size and sha256 only.
	PublicKey ed25519.PublicKey
}

// displayName is what per-source log lines call this channel.
func (s Source) displayName() string {
	if n := strings.TrimSpace(s.Name); n != "" {
		return n
	}
	return s.URL
}

const (
	// DefaultRetries is the contract's "最多重试 3 次".
	DefaultRetries = 3
	// DefaultBackoff is the first backoff step: 1s, then 2s, then 4s.
	DefaultBackoff = time.Second
	// DefaultMaxVersions keeps the installed version plus a few older ones so
	// rollback works across several updates without unbounded disk growth.
	DefaultMaxVersions = 5
	// DefaultLockStale is how old the lock directory must be before a crashed
	// holder's lock is taken over.
	DefaultLockStale = 15 * time.Minute
	// DefaultInterval is the polling period used by Run.
	DefaultInterval = 5 * time.Minute
	// maxPollBackoff caps the exponential wait between failed poll rounds.
	maxPollBackoff = 10 * time.Minute
)

// Options configures an Updater. Zero values are replaced by the defaults
// above, except Manifest/PublicKey which stay empty (unconfigured) and
// AutoApply which stays false (stage-only polling).
type Options struct {
	// Root is the data directory: current/, versions/, state.json live here.
	Root string
	// RulesDir is the directory the live files are written to, i.e. the one
	// the WAF actually reads. Empty means <root>/current. Hosts that keep
	// their rule directory elsewhere (e.g. the ruleset dir from config) point
	// this at it, so an update lands where the running process reads.
	RulesDir string
	// Manifest is the subscription source: http(s) URL, file:// URL or an
	// absolute local path.
	Manifest string
	// Sources lists every subscription channel to try. When it is empty the
	// single Manifest above is used as one unnamed source, so existing callers
	// and tests keep working unchanged.
	Sources []Source
	// AutoApply permits Run to install downloaded updates. The zero value only
	// stages verified candidates; explicit Update calls always retain apply semantics.
	AutoApply bool
	// Client is the HTTP client; nil means a client with a 60s timeout.
	Client *http.Client
	// Retries bounds attempts per network operation.
	Retries int
	// Backoff is the first retry delay, doubled on each subsequent attempt.
	Backoff time.Duration
	// PublicKey enables manifest signature verification when non-nil.
	PublicKey ed25519.PublicKey
	// MaxVersions caps retained snapshots.
	MaxVersions int
	// LockStale is the age after which a stale cross-process lock is taken.
	LockStale time.Duration
	// Now overrides the clock (tests).
	Now func() time.Time
	// Logf receives human-readable progress lines. Every resolved item
	// address and the signature decision are logged here.
	Logf func(format string, args ...any)
	// OnApplied, when set, is called after a version is committed and
	// state.json is saved. It is the seam a host program uses to reload the
	// new files into memory without restarting (e.g. rules.Reload +
	// semantic.Reload). It also runs on an up-to-date Update. An error is
	// logged and returned with a non-nil Result, preserving its cause for
	// errors.Is. The disk/state commit and any partial host-side work are not
	// undone; the caller must retry the reload or explicitly restore a version.
	OnApplied func(Result) error
	// ValidateCandidate, when set, runs after payload integrity checks and
	// before a candidate is committed to candidates/, versions/, current/, or
	// state.json. It receives bounded, detached bytes for exactly the files that
	// would be installed; mutating the snapshot cannot change installation data.
	ValidateCandidate func(context.Context, CandidateSnapshot) error
}

// CandidateSnapshot is the complete prospective managed file set presented to
// a host preflight callback. Files contains the bytes that will be installed;
// RemovedNames contains old managed file names that install would remove.
// The callback must treat this value as temporary and must not retain it.
type CandidateSnapshot struct {
	Version      string
	Files        []CandidateFile
	RemovedNames []string
}

// CandidateFile is one regular, non-symlink file in a CandidateSnapshot.
type CandidateFile struct {
	ID   string
	Kind subscribe.Kind
	Name string
	Data []byte
}

// maxCandidateSnapshotBytes bounds the detached payload copy made when a host
// preflight callback is configured. Manifest item sizes are already capped at
// 64 MiB each; this aggregate cap prevents 4096 items from exhausting memory.
const maxCandidateSnapshotBytes int64 = 64 << 20

// FileStatus reports one installed file.
type FileStatus struct {
	ID     string         `json:"id"`
	Kind   subscribe.Kind `json:"kind"`
	SHA256 string         `json:"sha256"`
	Size   int64          `json:"size"`
	OK     bool           `json:"ok"`
}

// Result describes one Update or Rollback call. A non-nil Result can accompany
// an OnApplied error: its version and file fields still describe committed disk
// state, while HotReload reports that loading into the host did not complete.
type Result struct {
	// Version is the version now installed.
	Version string `json:"version"`
	// Previous is the version that was installed before the call.
	Previous string `json:"previous,omitempty"`
	// Updated reports a disk update, including a committed Rollback, even if
	// OnApplied fails. It is false when the feed already matched the disk.
	Updated bool `json:"updated"`
	// UpToDate is true when the manifest version equals the installed one
	// and every installed file still matched its recorded digest.
	UpToDate bool `json:"upToDate"`
	// Files lists the files of the installed version.
	Files []FileStatus `json:"files"`
	// Attempts is how many manifest fetch attempts were needed.
	Attempts int `json:"attempts"`
	// Downloads counts payload files written in this call.
	Downloads int `json:"downloads"`
	// DurationMS is the wall-clock duration.
	DurationMS int64 `json:"durationMs"`
	// HotReload describes how the files become effective, or the outcome of
	// OnApplied when configured. It does not change Updated's disk semantics.
	HotReload string `json:"hotReload"`
	// Candidate describes a verified but inactive download produced by Stage.
	// Version/Files above continue to describe the installed version.
	Candidate *Candidate `json:"candidate,omitempty"`
}

// Candidate is a downloaded, integrity-checked set, not an approved or active
// policy. No replay, shadow or canary gate is implied by its presence.
type Candidate struct {
	Version   string       `json:"version"`
	Directory string       `json:"directory"`
	StagedAt  time.Time    `json:"stagedAt"`
	Files     []FileStatus `json:"files"`
	Digest    string       `json:"digest"`
}

// candidateRecord extends the public candidate status with private apply bindings.
// SourceURL and the other bindings are never returned through Status.
type candidateRecord struct {
	Candidate
	ManifestSHA256  string `json:"manifestSha256"`
	BaseVersion     string `json:"baseVersion"`
	BaseDigest      string `json:"baseDigest"`
	SourceURL       string `json:"sourceUrl"`
	SourceKeySHA256 string `json:"sourceKeySha256"`
}

// VersionEntry is one entry of the installed-version history.
type VersionEntry struct {
	Version   string    `json:"version"`
	AppliedAt time.Time `json:"appliedAt"`
}

// Status is the read-only view of the updater state.
type Status struct {
	Root            string         `json:"root"`
	RulesDir        string         `json:"rulesDir"`
	Manifest        string         `json:"manifest,omitempty"`
	Version         string         `json:"version,omitempty"`
	PreviousVersion string         `json:"previousVersion,omitempty"`
	AppliedAt       time.Time      `json:"appliedAt,omitempty"`
	History         []VersionEntry `json:"history"`
	Files           []FileStatus   `json:"files"`
	LastCheck       time.Time      `json:"lastCheck,omitempty"`
	LastError       string         `json:"lastError,omitempty"`
	// Busy is true when an update is running right now.
	Busy bool `json:"busy"`
	// Signed tells whether a manifest public key is configured.
	Signed bool `json:"signed"`
	// Candidate is independent of installed state and rollback snapshots.
	Candidate *Candidate `json:"candidate,omitempty"`
}
