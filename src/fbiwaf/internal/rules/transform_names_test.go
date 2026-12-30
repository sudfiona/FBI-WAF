package rules

import (
	"fmt"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestTransformNamesRejectUnknown(t *testing.T) {
	for _, action := range []string{"t:urldecdoe", "t:unknown", "t:", "t", "t:''", "t:' '", "t:%{TX:name}", "t:none,t:unknown", "t:unknown,t:none", "t:lowercase:extra"} {
		for _, source := range []string{
			fmt.Sprintf(`SecRule ARGS:q "@streq A" "id:bad,phase:2,deny,%s"`, action),
			fmt.Sprintf(`SecAction "id:bad,phase:2,pass,setvar:tx.leak=1,%s"`, action),
		} {
			rs, errs := ParseFile("transform.conf", source)
			if len(rs) != 0 || len(errs) != 1 || !strings.Contains(errs[0].Error(), "transform.conf:1:") || !strings.Contains(errs[0].Error(), "unsupported transformation") {
				t.Errorf("action=%q roots=%d errors=%v", action, len(rs), errs)
			}
		}
	}
}

func TestTransformNamesChainIsolation(t *testing.T) {
	for _, body := range []string{
		`SecRule ARGS:q "@streq A" "id:bad,phase:2,deny,chain,t:unknown,setvar:tx.leak=1"
SecRule ARGS:q "@streq A" "setvar:tx.leak=2"`,
		`SecRule ARGS:q "@streq A" "id:bad,phase:2,deny,chain,setvar:tx.leak=1"
SecRule ARGS:q "@streq A" "chain,t:unknown,setvar:tx.leak=2"
SecRule ARGS:q "@streq A" "setvar:tx.leak=3"`,
		`SecRule ARGS:q "@streq A" "id:bad,phase:2,deny,chain,setvar:tx.leak=1"
SecRule ARGS:q "@streq A" "t:,setvar:tx.leak=2"`,
	} {
		for _, detect := range []bool{false, true} {
			e := New(Options{})
			e.Load(map[string]string{"transform.conf": body + "\n" + `SecRule ARGS:q "@streq A" "id:guard,phase:2,deny"`})
			if st := e.Stats(); st.Rules != 1 || st.Chained != 0 || len(st.Errors) != 1 {
				t.Errorf("stats=%+v", st)
			}
			tr := tx.New()
			tr.Args.Add("q", "A", "get")
			if detect {
				e.Detect(tr, 2, nil)
			} else {
				e.Evaluate(tr, 2)
			}
			if tr.RuleID != "guard" || tr.GetTX("leak") != "" {
				t.Errorf("detect=%t rule=%q TX=%v", detect, tr.RuleID, tr.TX)
			}
		}
	}
}

func TestTransformNamesValidControls(t *testing.T) {
	for _, actions := range []string{"", ",t:NoNe", ",T:LoWeRcAsE,t:uppercase"} {
		rs, errs := ParseFile("known.conf", `SecRule ARGS:q "@streq A" "id:known,phase:2,deny`+actions+`"`)
		if len(rs) != 1 || len(errs) != 0 {
			t.Fatalf("actions=%q roots=%d errors=%v", actions, len(rs), errs)
		}
		if got := ApplyTransforms(rs[0].Transforms(), "A"); got != "A" {
			t.Errorf("actions=%q value=%q", actions, got)
		}
	}
}
