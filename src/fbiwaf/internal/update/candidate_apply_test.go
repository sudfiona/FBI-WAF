package update

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fbiwaf/internal/subscribe"
)

func TestApplyCandidateUsesStagedBytesWithoutFetching(t *testing.T) {
	root := t.TempDir()
	feed := filepath.Join(root, "feed")
	manifest := writeFeed(t, feed, "2026.12.14-1", []feedFile{{id: "rules", url: "rules.conf", kind: subscribe.KindRules, body: "SecRule ARGS \"@rx staged\" \"id:900001,deny\"\n"}}, "")
	up := newTestUpdater(t, filepath.Join(root, "data"), manifest)
	staged, err := up.Stage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if staged.Candidate == nil || staged.Candidate.Digest == "" {
		t.Fatalf("Stage candidate digest missing: %+v", staged.Candidate)
	}
	if err := os.RemoveAll(feed); err != nil {
		t.Fatal(err)
	}
	res, err := up.ApplyCandidate(context.Background(), staged.Candidate.Digest)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Updated || res.Version != "2026.12.14-1" || res.Attempts != 0 || res.Downloads != 0 {
		t.Fatalf("unexpected offline result: %+v", res)
	}
	if got := readFile(t, filepath.Join(root, "data", "current", "rules")); got != "SecRule ARGS \"@rx staged\" \"id:900001,deny\"\n" {
		t.Fatalf("installed wrong bytes: %q", got)
	}
}

func TestApplyCandidateConflictDoesNotChangeActiveState(t *testing.T) {
	root := t.TempDir()
	manifest := writeFeed(t, filepath.Join(root, "feed"), "2026.12.14-1", []feedFile{{id: "rules", url: "rules.conf", kind: subscribe.KindRules, body: "payload\n"}}, "")
	up := newTestUpdater(t, filepath.Join(root, "data"), manifest)
	_, err := up.Stage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := up.ApplyCandidate(context.Background(), "wrong"); !errors.Is(err, ErrCandidateConflict) {
		t.Fatalf("want candidate conflict, got %v", err)
	}
	if st, err := up.Status(); err != nil || st.Version != "" {
		t.Fatalf("conflict changed installed status: %+v %v", st, err)
	}
}

func TestApplyCandidateRejectsTamperedPayloadWithoutChangingState(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	manifest := writeFeed(t, filepath.Join(root, "feed"), "2026.12.14-1", []feedFile{{id: "rules", url: "rules.conf", kind: subscribe.KindRules, body: "payload\n"}}, "")
	up := newTestUpdater(t, data, manifest)
	staged, err := up.Stage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(statePath(data))
	stateExisted := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staged.Candidate.Directory, "rules"), []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := up.ApplyCandidate(context.Background(), staged.Candidate.Digest); !errors.Is(err, ErrCandidateConflict) {
		t.Fatalf("want candidate conflict for tamper, got %v", err)
	}
	after, err := os.ReadFile(statePath(data))
	if stateExisted && err != nil {
		t.Fatal(err)
	}
	if !stateExisted && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("candidate tamper created state: %v", err)
	}
	if stateExisted && string(before) != string(after) {
		t.Fatalf("candidate tamper changed state: before=%s after=%s", before, after)
	}
	if _, err := os.Stat(filepath.Join(data, "current", "rules")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("candidate tamper installed live bytes: %v", err)
	}
}

func TestApplyCandidateHostPreflightRejectionPreservesCallbackCause(t *testing.T) {
	root := t.TempDir()
	manifest := writeFeed(t, filepath.Join(root, "feed"), "2026.12.14-1", []feedFile{{id: "rules", url: "rules.conf", kind: subscribe.KindRules, body: "payload\n"}}, "")
	reject := errors.New("host parser rejected candidate")
	up, err := New(Options{Root: filepath.Join(root, "data"), Manifest: manifest, ValidateCandidate: func(context.Context, CandidateSnapshot) error { return reject }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := up.Stage(context.Background()); err == nil || !strings.Contains(err.Error(), reject.Error()) {
		t.Fatalf("Stage should preserve host rejection, got %v", err)
	}
}

func TestApplyCandidateHostRejectionDoesNotBecomeConflict(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	manifest := writeFeed(t, filepath.Join(root, "feed"), "2026.12.14-1", []feedFile{{id: "rules", url: "rules.conf", kind: subscribe.KindRules, body: "payload\n"}}, "")
	up := newTestUpdater(t, data, manifest)
	staged, err := up.Stage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	reject := errors.New("syntax rejected")
	up.opts.ValidateCandidate = func(context.Context, CandidateSnapshot) error { return reject }
	if _, err := up.ApplyCandidate(context.Background(), staged.Candidate.Digest); !errors.Is(err, reject) || errors.Is(err, ErrCandidateConflict) {
		t.Fatalf("host gate result should preserve its cause without conflict classification: %v", err)
	}
	if _, err := os.Stat(filepath.Join(data, "current", "rules")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected candidate changed live files: %v", err)
	}
}

func TestApplyCandidatePreflightMutationUsesPrivateBytesAndCancellationDoesNotCommit(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	manifest := writeFeed(t, filepath.Join(root, "feed"), "2026.12.14-1", []feedFile{{id: "rules", url: "rules.conf", kind: subscribe.KindRules, body: "original payload\n"}}, "")
	up := newTestUpdater(t, data, manifest)
	staged, err := up.Stage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	up.opts.ValidateCandidate = func(_ context.Context, snapshot CandidateSnapshot) error {
		snapshot.Files[0].Data[0] = 'X'
		snapshot.Files[0] = CandidateFile{}
		return nil
	}
	res, err := up.ApplyCandidate(context.Background(), staged.Candidate.Digest)
	if err != nil {
		t.Fatal(err)
	}
	if res.Version != "2026.12.14-1" || readFile(t, filepath.Join(data, "current", "rules")) != "original payload\n" {
		t.Fatalf("callback mutation affected installed bytes: %+v", res)
	}

	root2 := t.TempDir()
	data2 := filepath.Join(root2, "data")
	manifest2 := writeFeed(t, filepath.Join(root2, "feed"), "2026.12.15-1", []feedFile{{id: "rules", url: "rules.conf", kind: subscribe.KindRules, body: "cancel payload\n"}}, "")
	up2 := newTestUpdater(t, data2, manifest2)
	staged2, err := up2.Stage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	called := false
	up2.opts.ValidateCandidate = func(context.Context, CandidateSnapshot) error { cancel(); return nil }
	up2.opts.OnApplied = func(Result) error { called = true; return nil }
	if _, err := up2.ApplyCandidate(ctx, staged2.Candidate.Digest); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context cancellation, got %v", err)
	}
	if called {
		t.Fatal("OnApplied ran after cancelled preflight")
	}
	if _, err := os.Stat(filepath.Join(data2, "current", "rules")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cancelled apply touched live rules: %v", err)
	}
	if _, err := os.Stat(versionDir(data2, "2026.12.15-1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cancelled apply created version: %v", err)
	}
}
