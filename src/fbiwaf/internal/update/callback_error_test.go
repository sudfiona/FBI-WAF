package update

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// A callback runs after the disk commit. Its failure must reach callers without
// pretending that committed files, version history, or a rollback were undone.
func TestOnAppliedResultCommitContract(t *testing.T) {
	const v1, v2 = "2026.12.18-1", "2026.12.18-2"
	for _, operation := range []string{"new-version", "same-version", "rollback"} {
		for _, callback := range []string{"absent", "success", "failure"} {
			t.Run(operation+"/"+callback, func(t *testing.T) {
				root := t.TempDir()
				data := filepath.Join(root, "data")
				mp1 := writeFeed(t, filepath.Join(root, "feed1"), v1, fourKinds("v1"), "")
				mp2 := writeFeed(t, filepath.Join(root, "feed2"), v2, fourKinds("v2"), "")
				mustUpdate(t, newTestUpdater(t, data, mp1))
				if operation != "new-version" {
					mustUpdate(t, newTestUpdater(t, data, mp2))
				}

				wantVersion, wantPrevious, wantPrefix := v2, v1, "v2"
				wantUpdated, wantUpToDate, wantDownloads, wantHistory := true, false, 4, 2
				switch operation {
				case "same-version":
					wantPrevious = ""
					wantUpdated, wantUpToDate, wantDownloads = false, true, 0
				case "rollback":
					wantVersion, wantPrevious, wantPrefix = v1, v2, "v1"
					wantDownloads, wantHistory = 0, 1
				}

				cause := errors.New("host reload rejected committed rules")
				up := newTestUpdater(t, data, mp2)
				calls := 0
				if callback != "absent" {
					up.opts.OnApplied = func(got Result) error {
						calls++
						st, err := loadState(data)
						if err != nil {
							t.Fatal(err)
						}
						if st.Version != wantVersion || got.Version != wantVersion || got.Updated != wantUpdated {
							t.Fatalf("callback ran before commit: state=%+v result=%+v", st, got)
						}
						for _, f := range fourKinds(wantPrefix) {
							if body := readFile(t, filepath.Join(up.activeDir(), f.id)); body != f.body {
								t.Fatalf("callback saw uncommitted %s: %q", f.id, body)
							}
						}
						if callback == "failure" {
							return fmt.Errorf("reload host: %w", cause)
						}
						return nil
					}
				}

				var res *Result
				var err error
				if operation == "rollback" {
					res, err = up.Rollback(context.Background())
				} else {
					res, err = up.Update(context.Background())
				}
				if callback == "failure" {
					if !errors.Is(err, cause) {
						t.Fatalf("callback cause was lost: result=%+v err=%v", res, err)
					}
					if !strings.Contains(err.Error(), "已落盘") || !strings.Contains(err.Error(), "未完成") {
						t.Fatalf("error hides the committed disk / failed reload split: %v", err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
				if res == nil {
					t.Fatal("committed operation must retain its result even when the callback fails")
				}
				if res.Version != wantVersion || res.Previous != wantPrevious || res.Updated != wantUpdated || res.UpToDate != wantUpToDate || res.Downloads != wantDownloads {
					t.Fatalf("disk result was changed by callback outcome: %+v", res)
				}
				wantCalls := 1
				if callback == "absent" {
					wantCalls = 0
					wantNotice := HotReloadNotice
					if operation == "same-version" {
						wantNotice = "无变更"
					}
					if res.HotReload != wantNotice {
						t.Fatalf("no-callback behavior changed: %q", res.HotReload)
					}
				} else if callback == "failure" {
					if !strings.Contains(res.HotReload, "已落盘") || !strings.Contains(res.HotReload, "未完成") {
						t.Fatalf("HotReload incorrectly reports success: %q", res.HotReload)
					}
				} else if !strings.Contains(res.HotReload, "已加载") {
					t.Fatalf("successful callback must report loaded rules: %q", res.HotReload)
				}
				if calls != wantCalls {
					t.Fatalf("callback called %d times, want %d", calls, wantCalls)
				}
				if len(res.Files) != 4 {
					t.Fatalf("committed file result missing: %+v", res.Files)
				}
				for _, f := range res.Files {
					if !f.OK {
						t.Fatalf("committed file %s is not verified", f.ID)
					}
				}
				for _, f := range fourKinds(wantPrefix) {
					if got := readFile(t, filepath.Join(up.activeDir(), f.id)); got != f.body {
						t.Fatalf("callback failure undid committed file %s: %q", f.id, got)
					}
				}
				st, err := up.Status()
				if err != nil {
					t.Fatal(err)
				}
				if st.Version != wantVersion || len(st.History) != wantHistory || st.History[len(st.History)-1].Version != wantVersion {
					t.Fatalf("callback changed committed version/history: %+v", st)
				}
				if callback == "failure" && !strings.Contains(st.LastError, cause.Error()) {
					t.Fatalf("reload failure missing from status: %+v", st)
				}
				if callback != "failure" && st.LastError != "" {
					t.Fatalf("successful operation has LastError: %q", st.LastError)
				}
				if operation == "rollback" {
					if _, err := up.Rollback(context.Background()); !errors.Is(err, ErrNoRollback) {
						t.Fatalf("rollback history was not committed: %v", err)
					}
				} else if callback == "failure" {
					// Repeating apply retries the reload against the installed version;
					// it does not redownload or roll back the committed disk state.
					up.opts.OnApplied = func(Result) error { calls++; return nil }
					retry, err := up.Update(context.Background())
					if err != nil || retry == nil || retry.Updated || !retry.UpToDate || retry.Downloads != 0 || !strings.Contains(retry.HotReload, "已加载") || calls != 2 {
						t.Fatalf("reload retry did not recover: result=%+v err=%v calls=%d", retry, err, calls)
					}
					st, err = up.Status()
					if err != nil || st.LastError != "" || st.Version != wantVersion {
						t.Fatalf("reload retry left stale error/version: state=%+v err=%v", st, err)
					}
				}
			})
		}
	}
}
