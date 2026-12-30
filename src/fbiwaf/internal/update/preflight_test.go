package update

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPreflightMutationCannotChangePersistentPayload(t *testing.T) {
	root := t.TempDir()
	feed := filepath.Join(root, "feed")
	body := "stable rules\n"
	mp := writeFeed(t, feed, "2026.12.20-1", []feedFile{{id: "rules.conf", url: "rules.conf", kind: "rules", body: body}}, "")
	data := filepath.Join(root, "data")
	up, err := New(Options{Root: data, Manifest: mp, Retries: 1, ValidateCandidate: func(_ context.Context, s CandidateSnapshot) error {
		for i := range s.Files {
			if len(s.Files[i].Data) > 0 {
				s.Files[i].Data[0] = 'X'
			}
			s.Files[i].Data = []byte("callback mutation")
		}
		entries, _ := os.ReadDir(filepath.Join(data, ".tmp"))
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			_ = os.WriteFile(filepath.Join(data, ".tmp", e.Name(), "rules.conf"), []byte("disk mutation"), 0644)
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := up.Stage(context.Background())
	if err != nil || res == nil || res.Candidate == nil {
		t.Fatalf("Stage: %+v %v", res, err)
	}
	if got := readFile(t, filepath.Join(res.Candidate.Directory, "rules.conf")); got != body {
		t.Fatalf("candidate persisted callback mutation: %q", got)
	}
	res, err = up.Update(context.Background())
	if err != nil || res == nil {
		t.Fatalf("Update: %+v %v", res, err)
	}
	if got := readFile(t, filepath.Join(data, "current", "rules.conf")); got != body {
		t.Fatalf("live persisted callback mutation: %q", got)
	}
	if got := readFile(t, filepath.Join(data, "versions", "2026.12.20-1", "rules.conf")); got != body {
		t.Fatalf("version snapshot persisted callback mutation: %q", got)
	}
}

func TestPreflightCallbackCancellationCannotCommitSameVersionOrRollback(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	mp1 := writeFeed(t, filepath.Join(root, "feed1"), "2026.12.20-1", []feedFile{{id: "rules-20-attack", url: "rules.conf", kind: "rules", body: "v1\n"}}, "")
	mp2 := writeFeed(t, filepath.Join(root, "feed2"), "2026.12.20-2", []feedFile{{id: "rules-20-attack", url: "rules.conf", kind: "rules", body: "v2\n"}}, "")
	up := newTestUpdater(t, data, mp1)
	if _, err := up.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	up.opts.Manifest = mp2
	if _, err := up.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	beforeState := readFile(t, filepath.Join(data, "state.json"))
	beforeLive := readFile(t, filepath.Join(data, "current", "rules-20-attack"))
	for _, operation := range []string{"same-version", "rollback"} {
		t.Run(operation, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			up.opts.ValidateCandidate = func(_ context.Context, _ CandidateSnapshot) error { cancel(); return nil }
			var err error
			if operation == "same-version" {
				_, err = up.Update(ctx)
			} else {
				_, err = up.Rollback(ctx)
			}
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("error=%v", err)
			}
			if got := readFile(t, filepath.Join(data, "state.json")); got != beforeState {
				t.Fatal("canceled preflight changed state")
			}
			if got := readFile(t, filepath.Join(data, "current", "rules-20-attack")); got != beforeLive {
				t.Fatal("canceled preflight changed live")
			}
		})
		up.opts.ValidateCandidate = nil
	}
}
