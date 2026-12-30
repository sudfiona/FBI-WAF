package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/subscribe"
)

// The zero-value background policy must never perform an implicit apply.
func TestRunDefaultPolicyDoesNotApply(t *testing.T) {
	root, before := seedInstalled(t)
	data := filepath.Join(root, "data")
	stateBefore := readFile(t, filepath.Join(data, "state.json"))
	feed := filepath.Join(root, "candidate-feed")
	writeFeed(t, feed, "2026.12.20-2", fourKinds("pending"), "")
	var callbacks atomic.Int32
	rounds := make(chan struct{}, 1)
	up, err := New(Options{
		Root: data, Manifest: serveFeed(t, feed) + "/manifest.json", Retries: 1,
		OnApplied: func(Result) error { callbacks.Add(1); return nil },
		Logf: func(f string, _ ...any) {
			if strings.HasPrefix(f, "轮询完成") {
				select {
				case rounds <- struct{}{}:
				default:
				}
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- up.Run(ctx, time.Hour) }()
	select {
	case <-rounds:
	case <-time.After(5 * time.Second):
		cancel()
		<-done
		t.Fatal("poll did not complete")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run: %v", err)
	}
	if got := dirDigest(t, filepath.Join(data, "current")); got != before {
		t.Errorf("background polling changed active files: %s -> %s", before, got)
	}
	if got := readFile(t, filepath.Join(data, "state.json")); got != stateBefore {
		t.Errorf("background polling changed installed state: %s", got)
	}
	if got := callbacks.Load(); got != 0 {
		t.Errorf("background polling invoked OnApplied %d times", got)
	}
	// Downloading is still required: it is not enough to disable Run entirely.
	entries, err := os.ReadDir(filepath.Join(data, "candidates"))
	if err != nil || len(entries) == 0 {
		t.Errorf("no staged candidate: entries=%v err=%v", entries, err)
	}
	st, err := up.Status()
	if err != nil || st.Candidate == nil || st.Candidate.Version != "2026.12.20-2" || st.Version != "2026.12.14-1" {
		t.Fatalf("candidate and installed version must be separate: %+v err=%v", st, err)
	}
	for _, f := range fourKinds("pending") {
		if got := readFile(t, filepath.Join(st.Candidate.Directory, f.id)); got != f.body {
			t.Fatalf("candidate %s body=%q", f.id, got)
		}
	}
}

func TestStageKeepsLastGoodCandidateAndInstalledSnapshotsOnFailure(t *testing.T) {
	root, before := seedInstalled(t)
	data := filepath.Join(root, "data")
	feed := filepath.Join(root, "pending-feed")
	mp := writeFeed(t, feed, "2026.12.20-2", fourKinds("pending"), "")
	up := newTestUpdater(t, data, mp)
	res, err := up.Stage(context.Background())
	if err != nil || res == nil || res.Candidate == nil {
		t.Fatalf("Stage: %+v %v", res, err)
	}
	if res.Updated || res.UpToDate || res.Version != "2026.12.14-1" || res.Downloads != 4 {
		t.Fatalf("Stage claimed install: %+v", res)
	}
	for _, file := range res.Candidate.Files {
		if !file.OK {
			t.Fatalf("candidate not verified: %+v", file)
		}
	}
	candidateBefore := readFile(t, filepath.Join(data, "candidate.json"))
	installedSnapshot := dirDigest(t, filepath.Join(data, "versions", "2026.12.14-1"))
	writeFeed(t, feed, "2026.12.20-3", fourKinds("bad"), "semantic-features")
	if res, err := up.Stage(context.Background()); err == nil || res != nil {
		t.Fatalf("bad package accepted: %+v %v", res, err)
	}
	if got := readFile(t, filepath.Join(data, "candidate.json")); got != candidateBefore {
		t.Fatal("failure replaced last good candidate")
	}
	if got := dirDigest(t, filepath.Join(data, "current")); got != before {
		t.Fatal("Stage changed active files")
	}
	if got := dirDigest(t, filepath.Join(data, "versions", "2026.12.14-1")); got != installedSnapshot {
		t.Fatal("Stage changed rollback snapshot")
	}
	st, err := up.Status()
	if err != nil || st.Version != "2026.12.14-1" || len(st.History) != 1 || st.LastError == "" {
		t.Fatalf("last good lost: %+v %v", st, err)
	}
	entries, err := os.ReadDir(filepath.Join(data, ".tmp"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("failed stage leaked temp files: %v %v", entries, err)
	}
}

func TestStageVerifiesConfiguredSignature(t *testing.T) {
	root := t.TempDir()
	feed := filepath.Join(root, "feed")
	mp := writeFeed(t, feed, "2026.12.20-1", fourKinds("signed"), "")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	up, err := New(Options{Root: filepath.Join(root, "data"), Manifest: mp, PublicKey: pub, Retries: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := up.Stage(context.Background()); !errors.Is(err, subscribe.ErrSignatureMissing) {
		t.Fatalf("missing signature: %v", err)
	}
	raw := []byte(readFile(t, mp))
	sig, err := subscribe.SignManifest(raw, priv)
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	manifest["signature"] = sig
	signed, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mp, signed, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := up.Stage(context.Background())
	if err != nil || res == nil || res.Candidate == nil {
		t.Fatalf("valid signature: %+v %v", res, err)
	}
	manifest["channel"] = "altered"
	tampered, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mp, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := up.Stage(context.Background()); !errors.Is(err, subscribe.ErrSignatureInvalid) {
		t.Fatalf("invalid signature: %v", err)
	}
}

func TestStageSameVersionDoesNotReloadButExplicitUpdateDoes(t *testing.T) {
	root := t.TempDir()
	mp := writeFeed(t, filepath.Join(root, "feed"), "2026.12.20-1", fourKinds("v1"), "")
	calls := 0
	up, err := New(Options{Root: filepath.Join(root, "data"), Manifest: mp, AutoApply: false, OnApplied: func(Result) error { calls++; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := up.Update(context.Background()); err != nil || !res.Updated || calls != 1 {
		t.Fatalf("explicit update blocked: %+v err=%v calls=%d", res, err, calls)
	}
	stateBefore := readFile(t, filepath.Join(up.Root(), "state.json"))
	res, err := up.Stage(context.Background())
	if err != nil || !res.UpToDate || res.Updated || res.Downloads != 0 || calls != 1 {
		t.Fatalf("same-version Stage: %+v err=%v calls=%d", res, err, calls)
	}
	if got := readFile(t, filepath.Join(up.Root(), "state.json")); got != stateBefore {
		t.Fatal("same-version Stage changed installed state")
	}
	if res, err := up.Update(context.Background()); err != nil || !res.UpToDate || calls != 2 {
		t.Fatalf("explicit same-version update must retry reload: %+v err=%v calls=%d", res, err, calls)
	}
}

func TestStageSameVersionDoesNotRepairOrReplaceInstalledSnapshot(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	feed := filepath.Join(root, "feed")
	mp := writeFeed(t, feed, "2026.12.20-1", fourKinds("old"), "")
	up := newTestUpdater(t, data, mp)
	mustUpdate(t, up)
	snapshotBefore := dirDigest(t, filepath.Join(data, "versions", "2026.12.20-1"))
	stateBefore := readFile(t, filepath.Join(data, "state.json"))
	if err := os.WriteFile(filepath.Join(data, "current", "rules-20-attack"), []byte("operator-edited"), 0o644); err != nil {
		t.Fatal(err)
	}
	activeBefore := dirDigest(t, filepath.Join(data, "current"))
	writeFeed(t, feed, "2026.12.20-1", fourKinds("changed-feed"), "")
	first, err := up.Stage(context.Background())
	if err != nil || first.Candidate == nil {
		t.Fatalf("Stage: %+v %v", first, err)
	}
	second, err := up.Stage(context.Background())
	if err != nil || second.Candidate == nil {
		t.Fatalf("second Stage: %+v %v", second, err)
	}
	entries, err := os.ReadDir(filepath.Join(data, "candidates"))
	if err != nil || len(entries) != 1 || first.Candidate.Directory == second.Candidate.Directory {
		t.Fatalf("candidate replacement/prune failed: %v %v", entries, err)
	}
	if got := dirDigest(t, filepath.Join(data, "current")); got != activeBefore {
		t.Fatal("stage silently repaired active files")
	}
	if got := dirDigest(t, filepath.Join(data, "versions", "2026.12.20-1")); got != snapshotBefore {
		t.Fatal("same-version candidate replaced last-good snapshot")
	}
	if got := readFile(t, filepath.Join(data, "state.json")); got != stateBefore {
		t.Fatal("stage changed installed state")
	}
}
