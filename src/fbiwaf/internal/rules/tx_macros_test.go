package rules

import (
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestTXMacroCollectionSyntax(t *testing.T) {
	e := New(Options{})
	tr := tx.New()
	tr.SetTX("name", "value")
	tr.SetTX("dotted.name", "nested")
	for source, want := range map[string]string{
		"%{tx.name}": "value", "%{TX:name}": "value", "%{tX.NaMe}": "value",
		"x%{tx.name}/%{TX:dotted.name}y": "xvalue/nestedy",
		"%{tx.dotted.name}":              "nested", "%{tx.missing}": "", "literal": "literal",
		"%{tx.name": "%{tx.name", "%{UNKNOWN.name}": "",
	} {
		if got := e.expandMacros(source, tr); got != want {
			t.Errorf("expand(%q)=%q want %q", source, got, want)
		}
	}
}

func TestTXCaptureWholeMatchWithoutGroups(t *testing.T) {
	e := chainEngine(t, `SecRule ARGS:x "@rx hit" "id:whole-match,phase:2,pass,noscore,capture"`)
	tr := tx.New()
	tr.Args.Add("x", "prefix-hit-tail", "get")
	e.Evaluate(tr, 2)
	if tr.GetTX("0") != "hit" || tr.GetTX("1") != "" || tr.GetTX("tx.0") != "" {
		t.Fatalf("whole match not available: %v", tr.TX)
	}
}

func TestTXMacroFeedsSetvarArithmetic(t *testing.T) {
	e := chainEngine(t, `SecAction "id:init,phase:2,pass,noscore,setvar:tx.increment=2,setvar:tx.total=1"
SecAction "id:add,phase:2,pass,noscore,setvar:tx.total=+%{tx.increment}"
SecRule TX:total "@eq 3" "id:macro-arithmetic,phase:2,deny"`)
	tr := tx.New()
	e.Evaluate(tr, 2)
	if tr.GetTX("total") != "3" || tr.Action != "deny" || tr.RuleID != "macro-arithmetic" {
		t.Fatalf("macro arithmetic lost value: action=%s id=%s tx=%v", tr.Action, tr.RuleID, tr.TX)
	}
}

func TestTXCaptureStandardNumbering(t *testing.T) {
	e := chainEngine(t, `SecRule ARGS:token "@rx ^prefix-(hit)(-tail)?$" "id:capture,phase:2,pass,noscore,capture,setvar:tx.copy=%{tx.1}"
SecRule TX:copy "@streq hit" "id:captured-deny,phase:2,deny"`)
	tr := tx.New()
	tr.Args.Add("token", "prefix-hit", "get")
	e.Evaluate(tr, 2)
	for key, want := range map[string]string{"0": "prefix-hit", "1": "hit", "2": "", "copy": "hit"} {
		if got := tr.GetTX(key); got != want {
			t.Errorf("TX:%s=%q want %q", key, got, want)
		}
	}
	if tr.Action != "deny" || tr.RuleID != "captured-deny" {
		t.Fatalf("capture not available to following rule: action=%s id=%s", tr.Action, tr.RuleID)
	}
}

func TestTXCaptureReplacesOldSlots(t *testing.T) {
	e := chainEngine(t, `SecRule ARGS:first "@rx ^(a)(b)(c)$" "id:first,phase:2,pass,noscore,capture"
SecRule ARGS:second "@rx ^(z)$" "id:second,phase:2,pass,noscore,capture"`)
	tr := tx.New()
	tr.Args.Add("first", "abc", "get")
	tr.Args.Add("second", "z", "get")
	e.Evaluate(tr, 2)
	if tr.GetTX("0") != "z" || tr.GetTX("1") != "z" || tr.GetTX("2") != "" || tr.GetTX("3") != "" || tr.GetTX("tx.0") != "z" || tr.GetTX("tx.1") != "" || tr.GetTX("tx.2") != "" {
		t.Fatalf("capture slots stale or shifted: %v", tr.TX)
	}
}

func TestTXCaptureDoesNotReuseEarlierMatch(t *testing.T) {
	e := chainEngine(t, `SecRule ARGS:first "@rx ^(a)$" "id:first,phase:2,pass,noscore,capture"
SecRule ARGS:second "@streq z" "id:second,phase:2,pass,noscore,capture"`)
	tr := tx.New()
	tr.Args.Add("first", "a", "get")
	tr.Args.Add("second", "z", "get")
	e.Evaluate(tr, 2)
	if tr.GetTX("0") != "" || tr.GetTX("1") != "" || tr.GetTX("tx.0") != "" {
		t.Fatalf("capture reused non-regex match context: %v", tr.TX)
	}
}

func TestTXCaptureClearsUnconditionalAndNegativeContext(t *testing.T) {
	for _, next := range []string{
		`SecAction "id:second,phase:2,pass,noscore,capture"`,
		`SecRule !ARGS:second "@streq blocked" "id:second,phase:2,pass,noscore,capture"`,
		`SecRule ARGS:second "!@rx ^blocked$" "id:second,phase:2,pass,noscore,capture"`,
		`SecRule ARGS:second "!@validateUrlEncoding" "id:second,phase:2,pass,noscore,capture"`,
	} {
		e := chainEngine(t, `SecRule ARGS:first "@rx ^(a)$" "id:first,phase:2,pass,noscore,capture"`+"\n"+next)
		tr := tx.New()
		tr.Args.Add("first", "a", "get")
		tr.Args.Add("second", "z", "get")
		e.Evaluate(tr, 2)
		if tr.GetTX("0") != "" || tr.GetTX("1") != "" || tr.GetTX("tx.0") != "" {
			t.Fatalf("capture reused previous context for %s: %v", next, tr.TX)
		}
	}
}

func TestTXCaptureGlobalDoesNotAppendUnboundedCount(t *testing.T) {
	e := chainEngine(t, `SecRule ARGS:x "@rxglobal hit" "id:global-match,phase:2,pass,noscore,capture"`)
	tr := tx.New()
	tr.Args.Add("x", "hit"+strings.Repeat("a", 128*1024)+strings.Repeat("hit", 1024), "get")
	e.Evaluate(tr, 2)
	if tr.GetTX("0") != "hit" || tr.GetTX("1") != "" || tr.GetTX("tx.0") != "" || len(tr.Captures) != 1 {
		t.Fatalf("rxglobal appended nonstandard count: captures=%q tx=%v", tr.Captures, tr.TX)
	}
}

func TestTXCaptureIsOptInAndBounded(t *testing.T) {
	e := chainEngine(t, `SecRule ARGS:first "@rx ^(a)$" "id:first,phase:2,pass,noscore,capture"
SecRule ARGS:second "@rx ^(z)$" "id:second,phase:2,pass,noscore"`)
	tr := tx.New()
	tr.Args.Add("first", "a", "get")
	tr.Args.Add("second", "z", "get")
	e.Evaluate(tr, 2)
	if tr.GetTX("0") != "a" || tr.GetTX("1") != "a" {
		t.Fatalf("non-capture rule changed TX: %v", tr.TX)
	}
	pattern := "^" + strings.Repeat("(a)", 12) + "$"
	e = chainEngine(t, `SecRule ARGS:x "@rx `+pattern+`" "id:bounded,phase:2,pass,noscore,capture"`)
	tr = tx.New()
	tr.Args.Add("x", strings.Repeat("a", 12), "get")
	e.Evaluate(tr, 2)
	if tr.GetTX("0") != strings.Repeat("a", 12) || tr.GetTX("9") != "a" || tr.GetTX("10") != "" || len(tr.Captures) != 10 {
		t.Fatalf("capture budget/numbering: captures=%q tx=%v", tr.Captures, tr.TX)
	}
}
