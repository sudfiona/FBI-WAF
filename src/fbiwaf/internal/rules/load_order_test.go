package rules

import (
	"reflect"
	"sort"
	"testing"

	"fbiwaf/internal/tx"
)

func TestLoadOrderFilenameAndSourceOrder(t *testing.T) {
	// Ordinal full-name ordering, deliberately distinct from numeric/id ordering.
	names := []string{"2.conf", "10.conf", "A.conf", "a.conf", "dir/00.conf", `dir\00.conf`, "安全.conf"}
	wantNames := append([]string(nil), names...)
	sort.Strings(wantNames)
	files := make(map[string]string)
	for _, name := range names {
		files[name] = `SecAction "id:900,phase:2,pass,nolog,noscore"
SecRule ARGS:x "@streq yes" "id:100,phase:2,pass,nolog,noscore,chain"
SecRule ARGS:y "@streq yes" "nolog,noscore"`
	}
	before := make(map[string]string)
	for name, body := range files {
		before[name] = body
	}
	e := New(Options{})
	for i := 0; i < 128; i++ {
		e.Load(files)
		if got := e.Files(); !reflect.DeepEqual(got, wantNames) {
			t.Fatalf("reload=%d files=%q want=%q", i, got, wantNames)
		}
		if st := e.Stats(); !reflect.DeepEqual(st.Files, wantNames) || st.Rules != 14 || st.Chained != 7 || len(st.Errors) != 0 {
			t.Fatalf("reload=%d stats=%+v", i, st)
		}
		items := e.Items("", "", 0)
		for j, name := range wantNames {
			if items[j*2].File != name || items[j*2].ID != "900" || items[j*2+1].File != name || items[j*2+1].ID != "100" {
				t.Fatalf("source order or chain ownership changed: %+v", items)
			}
		}
	}
	if !reflect.DeepEqual(files, before) {
		t.Fatal("Load changed caller map")
	}
}

func TestLoadOrderMacroInitialization(t *testing.T) {
	e := New(Options{InboundThreshold: 100})
	files := map[string]string{
		"10-guard.conf": `SecRule ARGS:token "@streq %{tx.expected}" "id:guard,phase:2,deny,t:none,severity:CRITICAL"`,
		"00-init.conf":  `SecAction "id:init,phase:2,pass,nolog,noscore,setvar:tx.expected=blocked"`,
	}
	for i := 0; i < 64; i++ {
		e.Load(files)
		for _, detect := range []bool{false, true} {
			for _, input := range []string{"blocked", "safe", ""} {
				tr := tx.New()
				tr.Args.Add("token", input, "get")
				if detect {
					e.Detect(tr, 2, nil)
				} else {
					e.Evaluate(tr, 2)
				}
				guardMatches := 0
				for _, finding := range tr.Findings() {
					if finding.RuleID == "guard" {
						guardMatches++
					}
				}
				if tr.GetTX("expected") != "blocked" || (tr.RuleID == "guard") != (input == "blocked") || guardMatches != loadOrderBoolInt(input == "blocked") || len(tr.Findings()) != 1+loadOrderBoolInt(input == "blocked") {
					t.Fatalf("reload=%d detect=%t input=%q id=%s tx=%v findings=%+v", i, detect, input, tr.RuleID, tr.TX, tr.Findings())
				}
			}
		}
	}
}

func loadOrderBoolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func TestLoadOrderFirstDisruptiveAction(t *testing.T) {
	for _, first := range []string{"allow", "deny"} {
		other := "deny"
		if first == "deny" {
			other = "allow"
		}
		files := map[string]string{
			"00-first.conf": `SecRule ARGS:token "@streq yes" "id:first,phase:2,` + first + `"`,
			"10-other.conf": `SecRule ARGS:token "@streq yes" "id:other,phase:2,` + other + `"`,
		}
		e := New(Options{})
		for i := 0; i < 64; i++ {
			e.Load(files)
			tr := tx.New()
			tr.Args.Add("token", "yes", "get")
			e.Evaluate(tr, 2)
			if tr.RuleID != "first" || tr.Action != first {
				t.Fatalf("reload=%d want first %s, got id=%s action=%s", i, first, tr.RuleID, tr.Action)
			}
		}
	}
}

func TestLoadOrderStatsOwnsSnapshots(t *testing.T) {
	e := New(Options{})
	e.Load(map[string]string{"a.conf": "SecRule", "b.conf": "SecRule"})
	before := e.Stats()
	if len(before.Errors) != 2 {
		t.Fatalf("fixture did not produce two parse errors: %+v", before)
	}
	wantFiles, wantErrors := append([]string(nil), before.Files...), append([]string(nil), before.Errors...)
	before.Files[0], before.Errors[0] = "mutated-file", "mutated-error"
	if got := e.Stats(); !reflect.DeepEqual(got.Files, wantFiles) || !reflect.DeepEqual(got.Errors, wantErrors) {
		t.Fatalf("Stats caller mutated engine state: %+v", got)
	}
	files := e.Files()
	files[0] = "also-mutated"
	if !reflect.DeepEqual(e.Files(), wantFiles) {
		t.Fatal("Files caller mutated engine state")
	}
	retained := e.Stats()
	e.Load(nil)
	if got := e.Stats(); got.Rules != 0 || len(got.Files) != 0 || len(got.Errors) != 0 {
		t.Fatalf("empty reload retained old state: %+v", got)
	}
	if !reflect.DeepEqual(retained.Files, wantFiles) || !reflect.DeepEqual(retained.Errors, wantErrors) {
		t.Fatal("reload changed retained snapshot")
	}
}
