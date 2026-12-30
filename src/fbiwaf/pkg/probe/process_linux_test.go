//go:build linux

package probe

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestReadProcessState(t *testing.T) {
	d := t.TempDir()
	// Fields 3..22: state, ppid, 17 intermediate fields, then starttime.
	stat := "42 (worker (safe)) S 7 " + strings.Repeat("1 ", 17) + "12345"
	if err := os.WriteFile(filepath.Join(d, "stat"), []byte(stat), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "status"), []byte("Name:\tworker\nUid:\t1000\t2000\t3000\t4000\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := readProcessState(d)
	if err != nil {
		t.Fatal(err)
	}
	if s.name != "worker (safe)" || s.ppid != "7" || s.uid != "1000" || s.euid != "2000" || s.startTime != "12345" {
		t.Fatal(s)
	}
}

func TestReadProcessStateLiveProc(t *testing.T) {
	s, err := readProcessState(filepath.Join("/proc", strconv.Itoa(os.Getpid())))
	if err != nil {
		t.Fatal(err)
	}
	if s.name == "" || s.startTime == "" || s.uid != strconv.Itoa(os.Getuid()) || s.euid != strconv.Itoa(os.Geteuid()) {
		t.Fatalf("live process identity mismatch: %+v", s)
	}
}
func TestProcessEventsHaveIdentityAndDetectPrivilegeTransition(t *testing.T) {
	before := map[string]processState{"10": {name: "worker", ppid: "1", uid: "1000", euid: "1000"}, "1": {name: "init", uid: "0", euid: "0"}}
	after := map[string]processState{"10": {name: "worker", ppid: "1", uid: "1000", euid: "0"}, "1": {name: "init", uid: "0", euid: "0"}, "20": {name: "new-root", ppid: "10", uid: "1000", euid: "0"}}
	events := processEvents(before, after)
	if len(events) != 2 {
		t.Fatal(events)
	}
	for _, e := range events {
		if e.EventID == "" || e.TraceID == "" || e.OccurredAt <= 0 || e.AppPID == "" {
			t.Fatal(e)
		}
		if e.RiskLevel != High || e.EventType != "privilege_escalate" {
			t.Fatal(e)
		}
	}
}
