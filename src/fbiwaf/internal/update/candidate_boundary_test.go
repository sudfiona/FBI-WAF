package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"fbiwaf/internal/subscribe"
)

func candidateBoundaryFeed(t *testing.T, feed, version, body string) string {
	t.Helper()
	return writeFeed(t, feed, version, []feedFile{{id: "rules", url: "rules.conf", kind: subscribe.KindRules, body: body}}, "")
}

func candidateBoundaryStage(t *testing.T, up *Updater) *Candidate {
	t.Helper()
	res, err := up.Stage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Candidate == nil || res.Candidate.Digest == "" {
		t.Fatalf("missing candidate: %+v", res)
	}
	return res.Candidate
}

// Capture directories as well as every byte: a rejected apply must not create
// a version snapshot, alter active files, prune history, or rewrite metadata.
func candidateBoundaryTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if entry.IsDir() {
			out[rel] = "directory"
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			out[rel] = "symlink:" + target
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out[rel] = "file:" + string(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func candidateBoundaryConflict(t *testing.T, up *Updater, digest string) {
	t.Helper()
	before := candidateBoundaryTree(t, up.Root())
	res, err := up.ApplyCandidate(context.Background(), digest)
	if !errors.Is(err, ErrCandidateConflict) || res != nil {
		t.Fatalf("want conflict with nil result, got %+v, %v", res, err)
	}
	after := candidateBoundaryTree(t, up.Root())
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("rejected candidate changed data tree\nbefore=%#v\nafter=%#v", before, after)
	}
}

func candidateBoundaryRewriteDirectory(t *testing.T, data, directory string) {
	t.Helper()
	path := filepath.Join(data, "candidate.json")
	var record map[string]any
	if err := json.Unmarshal([]byte(readFile(t, path)), &record); err != nil {
		t.Fatal(err)
	}
	record["directory"] = directory
	b, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCandidateBoundaryDirectoryEscapeNeverDeletesExternalData(t *testing.T) {
	for _, name := range []string{"outside", "same-prefix-sibling", "dotdot"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			data := filepath.Join(root, "data")
			feed := filepath.Join(root, "feed")
			manifest := candidateBoundaryFeed(t, feed, "2026.12.14-1", "active-A\n")
			up := newTestUpdater(t, data, manifest)
			mustUpdate(t, up)
			candidateBoundaryFeed(t, feed, "2026.12.14-3", "candidate-C\n")
			candidate := candidateBoundaryStage(t, up)
			external := filepath.Join(root, "external")
			if name == "same-prefix-sibling" {
				external = filepath.Join(data, "candidates-evil", "child")
			}
			if err := os.MkdirAll(external, 0o755); err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(external, "marker")
			if err := os.WriteFile(marker, []byte("do-not-delete"), 0o644); err != nil {
				t.Fatal(err)
			}
			directory := external
			if name == "dotdot" {
				directory = filepath.Join(data, "candidates") + string(os.PathSeparator) + ".." + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "external"
			}
			candidateBoundaryRewriteDirectory(t, data, directory)
			candidateBoundaryConflict(t, up, candidate.Digest)
			if got := readFile(t, marker); got != "do-not-delete" {
				t.Fatalf("external marker changed: %q", got)
			}
		})
	}
}

func TestCandidateBoundaryABARollbackInvalidatesOldCandidate(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	feed := filepath.Join(root, "feed")
	manifest := candidateBoundaryFeed(t, feed, "2026.12.14-1", "active-A\n")
	up := newTestUpdater(t, data, manifest)
	mustUpdate(t, up)
	candidateBoundaryFeed(t, feed, "2026.12.14-3", "candidate-C\n")
	candidate := candidateBoundaryStage(t, up)
	candidateBoundaryFeed(t, feed, "2026.12.14-2", "active-B\n")
	mustUpdate(t, up)
	res, err := up.Rollback(context.Background())
	if err != nil || res.Version != "2026.12.14-1" {
		t.Fatalf("rollback: %+v %v", res, err)
	}
	if got := readFile(t, filepath.Join(data, "current", "rules")); got != "active-A\n" {
		t.Fatalf("not back at A: %q", got)
	}
	candidateBoundaryConflict(t, up, candidate.Digest)
}

func TestCandidateBoundaryHistoricalVersionCannotBeOverwritten(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	feed := filepath.Join(root, "feed")
	manifest := candidateBoundaryFeed(t, feed, "2026.12.14-1", "historical-A\n")
	up := newTestUpdater(t, data, manifest)
	mustUpdate(t, up)
	candidateBoundaryFeed(t, feed, "2026.12.14-2", "active-B\n")
	mustUpdate(t, up)
	candidateBoundaryFeed(t, feed, "2026.12.14-1", "replacement-A\n")
	candidate := candidateBoundaryStage(t, up)
	candidateBoundaryConflict(t, up, candidate.Digest)
	if got := readFile(t, filepath.Join(data, "versions", "2026.12.14-1", "rules")); got != "historical-A\n" {
		t.Fatalf("historical snapshot overwritten: %q", got)
	}
}

func TestCandidateBoundaryRebuiltUpdaterHonorsTrustRemovalAndRotation(t *testing.T) {
	for _, name := range []string{"source-removed", "key-rotated"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			data := filepath.Join(root, "data")
			feed := filepath.Join(root, "feed")
			manifest := candidateBoundaryFeed(t, feed, "2026.12.14-1", "active-A\n")
			mustUpdate(t, newTestUpdater(t, data, manifest))
			candidateBoundaryFeed(t, feed, "2026.12.14-3", "candidate-C\n")
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			raw := []byte(readFile(t, manifest))
			sig, err := subscribe.SignManifest(raw, priv)
			if err != nil {
				t.Fatal(err)
			}
			var document map[string]any
			if err := json.Unmarshal(raw, &document); err != nil {
				t.Fatal(err)
			}
			document["signature"] = sig
			signed, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(manifest, signed, 0o644); err != nil {
				t.Fatal(err)
			}
			up, err := New(Options{Root: data, Manifest: manifest, PublicKey: pub})
			if err != nil {
				t.Fatal(err)
			}
			candidate := candidateBoundaryStage(t, up)
			opts := Options{Root: data}
			if name == "key-rotated" {
				other, _, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				opts.Manifest = manifest
				opts.PublicKey = other
			}
			rebuilt, err := New(opts)
			if err != nil {
				t.Fatal(err)
			}
			candidateBoundaryConflict(t, rebuilt, candidate.Digest)
		})
	}
}

func TestCandidateBoundaryTamperedPayloadPreservesInstalledState(t *testing.T) {
	for _, name := range []string{"same-size-content", "missing"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			data := filepath.Join(root, "data")
			feed := filepath.Join(root, "feed")
			manifest := candidateBoundaryFeed(t, feed, "2026.12.14-1", "active-A\n")
			up := newTestUpdater(t, data, manifest)
			mustUpdate(t, up)
			candidateBoundaryFeed(t, feed, "2026.12.14-3", "candidate-C\n")
			candidate := candidateBoundaryStage(t, up)
			payload := filepath.Join(candidate.Directory, "rules")
			if name == "missing" {
				if err := os.Remove(payload); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(payload, []byte("candidate-X\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			candidateBoundaryConflict(t, up, candidate.Digest)
		})
	}
}

func TestCandidateBoundarySymlinkDirectoryRejected(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	feed := filepath.Join(root, "feed")
	manifest := candidateBoundaryFeed(t, feed, "2026.12.14-1", "active-A\n")
	up := newTestUpdater(t, data, manifest)
	mustUpdate(t, up)
	candidateBoundaryFeed(t, feed, "2026.12.14-3", "candidate-C\n")
	candidate := candidateBoundaryStage(t, up)
	alias := filepath.Join(data, "candidates", "alias")
	if err := os.Symlink(candidate.Directory, alias); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	candidateBoundaryRewriteDirectory(t, data, alias)
	candidateBoundaryConflict(t, up, candidate.Digest)
}

func TestCandidateBoundaryApplyHostGateCauseAndCancellationPreserved(t *testing.T) {
	for _, name := range []string{"reject", "cancel"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			data := filepath.Join(root, "data")
			feed := filepath.Join(root, "feed")
			manifest := candidateBoundaryFeed(t, feed, "2026.12.14-1", "active-A\n")
			mustUpdate(t, newTestUpdater(t, data, manifest))
			candidateBoundaryFeed(t, feed, "2026.12.14-3", "candidate-C\n")
			reject := errors.New("independent host gate rejection")
			refusing := false
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			up, err := New(Options{Root: data, Manifest: manifest, ValidateCandidate: func(context.Context, CandidateSnapshot) error {
				if !refusing {
					return nil
				}
				if name == "cancel" {
					cancel()
					return nil
				}
				return reject
			}})
			if err != nil {
				t.Fatal(err)
			}
			candidate := candidateBoundaryStage(t, up)
			refusing = true
			before := candidateBoundaryTree(t, data)
			res, err := up.ApplyCandidate(ctx, candidate.Digest)
			want := reject
			if name == "cancel" {
				want = context.Canceled
			}
			if !errors.Is(err, want) || res != nil {
				t.Fatalf("host gate cause lost: result=%+v err=%v want=%v", res, err, want)
			}
			if after := candidateBoundaryTree(t, data); !reflect.DeepEqual(before, after) {
				t.Fatalf("host gate failure changed data tree: before=%#v after=%#v", before, after)
			}
		})
	}
}
