package rules

import (
	"os"
	"path/filepath"
	"testing"

	"fbiwaf/internal/tx"
)

func TestIPFileLoadsAddressesAndPrefixes(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ips.txt"), []byte("# example\r\n198.51.100.7, 203.0.113.99/24 # network\n2001:db8:abcd::9/48\n::ffff:192.0.2.0/120\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rs, es := ParseFile(filepath.Join(dir, "rules.conf"), `SecRule REMOTE_ADDR "@ipMatchFromFile ips.txt" "id:ipfile,phase:1,deny"`)
	if len(es) != 0 || len(rs) != 1 {
		t.Fatalf("rules=%d errors=%v", len(rs), es)
	}
	for _, tc := range []struct {
		input string
		want  bool
	}{{"198.51.100.7", true}, {"198.51.100.8", false}, {"203.0.113.1", true}, {"203.0.114.1", false}, {"2001:db8:abcd::12", true}, {"2001:db8:abce::12", false}, {"::ffff:192.0.2.8", true}, {"192.0.2.8", false}, {"ips.txt", false}, {"", false}} {
		hit, caps := New(Options{}).matchOp(rs[0].Op, tc.input, tx.New())
		if hit != tc.want || caps != nil {
			t.Errorf("input=%q hit=%v want=%v caps=%v", tc.input, hit, tc.want, caps)
		}
	}
}

func TestIPFileRejectsInvalidEntriesAndChains(t *testing.T) {
	dir := t.TempDir()
	for _, data := range []string{"bad-ip", "192.0.2.1/33", "2001:db8::/129", "192.0.2.1-192.0.2.5", "fe80::1%eth0", "192.0.2.1\ninvalid"} {
		if err := os.WriteFile(filepath.Join(dir, "ips.txt"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		rs, es := ParseFile(filepath.Join(dir, "rules.conf"), `SecRule REMOTE_ADDR "!@ipMatchFromFile ips.txt" "id:bad,phase:1,deny,chain"`+"\n"+`SecRule REQUEST_URI "@contains /" "setvar:tx.bad=1"`+"\n"+`SecRule REMOTE_ADDR "@streq 192.0.2.1" "id:guard,phase:1,pass"`)
		if len(es) != 1 || len(rs) != 1 || findAction(rs[0].Actions, "id").Arg != "guard" {
			t.Errorf("data=%q rules=%d errors=%v", data, len(rs), es)
		}
	}
}

func TestIPFileSnapshotRequiresReload(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "ips.txt")
	if err := os.WriteFile(file, []byte("192.0.2.1"), 0600); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(dir, "rules.conf")
	body := `SecRule REMOTE_ADDR "@ipMatchFromFile ips.txt" "id:ipfile,phase:1,deny"`
	rs, es := ParseFile(source, body)
	if len(es) != 0 || len(rs) != 1 {
		t.Fatalf("errors=%v", es)
	}
	if err := os.WriteFile(file, []byte("192.0.2.2"), 0600); err != nil {
		t.Fatal(err)
	}
	e := New(Options{})
	for input, want := range map[string]bool{"192.0.2.1": true, "192.0.2.2": false} {
		if got, _ := e.matchOp(rs[0].Op, input, tx.New()); got != want {
			t.Errorf("snapshot input=%s got=%v", input, got)
		}
	}
	updated, es := ParseFile(source, body)
	if len(es) != 0 || len(updated) != 1 {
		t.Fatalf("reload errors=%v", es)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	for input, want := range map[string]bool{"192.0.2.1": false, "192.0.2.2": true} {
		if got, _ := e.matchOp(updated[0].Op, input, tx.New()); got != want {
			t.Errorf("reload input=%s got=%v", input, got)
		}
	}
	if _, es := ParseFile(source, body); len(es) != 1 {
		t.Fatalf("deleted file reload errors=%v", es)
	}
	if got, _ := e.matchOp(OpSpec{Name: "ipmatchfromfile", Arg: "192.0.2.1"}, "192.0.2.1", tx.New()); got {
		t.Error("unprepared file operator used its argument as inline data")
	}
}
