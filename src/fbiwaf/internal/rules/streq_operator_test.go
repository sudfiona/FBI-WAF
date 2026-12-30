package rules

import (
	"fmt"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestStreqExactBytes(t *testing.T) {
	e := New(Options{})
	tr := tx.New()
	for _, tc := range []struct {
		name, input, arg string
		want             bool
	}{
		{"empty", "", "", true},
		{"same", "private", "private", true},
		{"leading zero", "000041", "41", false},
		{"decimal", "41.0", "41", false},
		{"exponent", "41e0", "41", false},
		{"signed", "+41", "41", false},
		{"trim", " \t41\r\n", "41", false},
		{"negative zero", "-0", "0", false},
		{"float precision", "9007199254740992", "9007199254740993", false},
		{"infinity", "+Inf", "Inf", false},
		{"case", "Private", "private", false},
		{"unicode case", "K", "K", false},
		{"unicode normalization", "é", "e\u0301", false},
		{"nul same", "a\x00b", "a\x00b", true},
		{"nul suffix", "a\x00b", "a\x00c", false},
		{"binary same", "\xff\x80", "\xff\x80", true},
		{"binary different", "\xff\x80", "\xff\x81", false},
		{"prefix", "abc!", "abc", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, caps := e.matchOp(OpSpec{Name: "streq", Arg: tc.arg}, tc.input, tr)
			if got != tc.want || len(caps) != 0 {
				t.Fatalf("streq input=%q arg=%q got=%t caps=%v want=%t", tc.input, tc.arg, got, caps, tc.want)
			}
		})
	}
}

func TestStreqRuntimeMacrosAndEqIsolation(t *testing.T) {
	e := New(Options{})
	tr := tx.New()
	tr.SetTX("target", "000041")
	tr.SetTX("nested", "%{tx.target}")
	for _, tc := range []struct {
		arg, input string
		want       bool
	}{
		{"%{tx.target}", "000041", true},
		{"%{TX:target}", "000041", true},
		{"%{tx.target}", "41", false},
		{"%{tx.target}", "%{tx.target}", false},
		{"%{tx.missing}", "", true},
		{"%{tx.missing}", "%{tx.missing}", false},
		{"[%{tx.target}]", "[000041]", true},
		{"%{tx.nested}", "%{tx.target}", true},
		{"%{tx.nested}", "000041", false},
		{"%{tx.target", "%{tx.target", true},
	} {
		got, caps := e.matchOp(OpSpec{Name: "streq", Arg: tc.arg}, tc.input, tr)
		if got != tc.want || len(caps) != 0 {
			t.Errorf("macro streq arg=%q input=%q got=%t want=%t", tc.arg, tc.input, got, tc.want)
		}
	}
	// eq remains distinct from streq after the integer-prefix compatibility fix.
	for _, tc := range []struct {
		arg, input string
		want       bool
	}{
		{"41", "000041", true}, {"41", "41e0", true},
		{"text", "text", true}, {"41", "41x", true},
		{"%{tx.target}", "000041", true},
	} {
		if got, _ := e.matchOp(OpSpec{Name: "eq", Arg: tc.arg}, tc.input, tr); got != tc.want {
			t.Errorf("eq control arg=%q input=%q got=%t want=%t", tc.arg, tc.input, got, tc.want)
		}
	}
	for _, input := range []string{"000041", "41"} {
		e := chainEngine(t, `SecAction "id:streq-init,phase:2,pass,nolog,noscore,setvar:tx.target=000041"
SecRule ARGS:token "@streq %{TX:target}" "id:streq-runtime,phase:2,deny,t:none"`)
		tr := tx.New()
		tr.Args.Add("token", input, "get")
		e.Evaluate(tr, 2)
		if (tr.RuleID == "streq-runtime") != (input == "000041") {
			t.Fatalf("parsed macro input=%q action=%s rule=%s", input, tr.Action, tr.RuleID)
		}
	}
}

func TestStreqByteAndLengthBoundaries(t *testing.T) {
	e, tr := New(Options{}), tx.New()
	for a := 0; a < 256; a++ {
		for b := 0; b < 256; b++ {
			left, right := string([]byte{byte(a)}), string([]byte{byte(b)})
			got, _ := e.matchOp(OpSpec{Name: "streq", Arg: right}, left, tr)
			if got != (a == b) {
				t.Fatalf("byte equality %02x/%02x got=%t", a, b, got)
			}
		}
	}
	for n := 0; n < 1000; n++ {
		arg := fmt.Sprint(n)
		if got, _ := e.matchOp(OpSpec{Name: "streq", Arg: arg}, "0"+arg, tr); got {
			t.Fatalf("numeric spelling folded: %q", arg)
		}
	}
	prefix := strings.Repeat("a\x00\xff", 400000)
	for _, suffix := range []string{"", "!", "\x00"} {
		got, _ := e.matchOp(OpSpec{Name: "streq", Arg: prefix}, prefix+suffix, tr)
		if got != (suffix == "") {
			t.Fatalf("long prefix suffix %q got=%t", suffix, got)
		}
	}
}

func TestStreqParsedNegationAndMissingValue(t *testing.T) {
	for _, negated := range []bool{false, true} {
		op := "@streq"
		if negated {
			op = "!@streq"
		}
		e := chainEngine(t, fmt.Sprintf(`SecRule ARGS:token "%s 41" "id:streq-negation,phase:2,deny,t:none"`, op))
		for _, tc := range []struct {
			input   string
			present bool
		}{{"41", true}, {"000041", true}, {"41", false}} {
			tr := tx.New()
			if tc.present {
				tr.Args.Add("token", tc.input, "get")
			}
			e.Evaluate(tr, 2)
			want := tc.present && ((tc.input == "41") != negated)
			if (tr.Action == "deny") != want || len(tr.Finds) != boolCount(want) {
				t.Errorf("negated=%t input=%q present=%t action=%s findings=%v want=%t", negated, tc.input, tc.present, tr.Action, tr.Finds, want)
			}
		}
	}
}

func boolCount(value bool) int {
	if value {
		return 1
	}
	return 0
}
