package rules

import (
	"fmt"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestOperatorNamesRejectUnknown(t *testing.T) {
	for _, raw := range []string{"@contians A", "!@notAnOperator A", "@", "!@", "@ A", "@geoLookup A", "@verifyCC A", "@beginsWithWord A"} {
		source := fmt.Sprintf(`SecRule ARGS:q "%s" "id:broken,phase:2,deny"`, raw)
		rs, errs := ParseFile("operator.conf", source)
		if len(rs) != 0 || len(errs) != 1 || !strings.Contains(errs[0].Error(), "operator.conf:1:") {
			t.Errorf("operator=%q roots=%d errs=%v", raw, len(rs), errs)
		}
	}
}

func TestOperatorNamesUnknownNeverFallsBackToSubstring(t *testing.T) {
	for _, argument := range []string{"", "A", "[", "literal"} {
		hit, caps := New(Options{}).matchOp(OpSpec{Name: "contians", Arg: argument}, "literal A [", tx.New())
		if hit || caps != nil {
			t.Errorf("unknown argument=%q hit=%t captures=%q", argument, hit, caps)
		}
	}
}

func TestOperatorNamesChainIsolation(t *testing.T) {
	for _, body := range []string{
		`SecRule ARGS:q "@contians A" "id:bad,phase:2,deny,chain,setvar:tx.leak=1"
SecRule ARGS:q "@streq A" "setvar:tx.leak=2"`,
		`SecRule ARGS:q "@streq A" "id:bad,phase:2,deny,chain,setvar:tx.leak=1"
SecRule ARGS:q "!@contians B" "chain,setvar:tx.leak=2"
SecRule ARGS:q "@streq A" "setvar:tx.leak=3"`,
	} {
		for _, detect := range []bool{false, true} {
			e := New(Options{})
			e.Load(map[string]string{"operator.conf": body + "\n" + `SecRule ARGS:q "@streq A" "id:guard,phase:2,deny"`})
			if st := e.Stats(); st.Rules != 1 || len(st.Errors) != 1 {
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
				t.Errorf("detect=%t rule=%q tx=%v", detect, tr.RuleID, tr.TX)
			}
		}
	}
}

func TestOperatorNamesRetainSourceControls(t *testing.T) {
	for _, raw := range []string{"@CoNtAiNs A", "@unconditionalMatch", "@unconditionalMatchNoChain", "A", ""} {
		rs, errs := ParseFile("known.conf", fmt.Sprintf(`SecRule ARGS:q "%s" "id:known,phase:2,deny"`, raw))
		if len(rs) != 1 || len(errs) != 0 {
			t.Errorf("operator=%q roots=%d errs=%v", raw, len(rs), errs)
		}
	}
	e := New(Options{})
	e.Load(map[string]string{"action.conf": `SecAction "id:action,phase:1,pass,setvar:tx.initialized=1"`})
	tr := tx.New()
	e.Evaluate(tr, 1)
	if tr.GetTX("initialized") != "1" {
		t.Errorf("SecAction TX=%v", tr.TX)
	}
}
