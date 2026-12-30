package rules

import (
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestTrimTransformByteWhitespace(t *testing.T) {
	for _, tc := range []struct{ input, both, left, right string }{
		{"", "", "", ""},
		{" \t\n\v\f\r", "", "", ""},
		{"\v\fA\r\tB\f\v", "A\r\tB", "A\r\tB\f\v", "\v\fA\r\tB"},
		{"\u00a0 A \u3000", "\u00a0 A \u3000", "\u00a0 A \u3000", "\u00a0 A \u3000"},
		{" \u0085A\u00a0\t", "\u0085A\u00a0", "\u0085A\u00a0\t", " \u0085A\u00a0"},
		{" \xff\xc0\x80A\x00 \v", "\xff\xc0\x80A\x00", "\xff\xc0\x80A\x00 \v", " \xff\xc0\x80A\x00"},
		{"\x00 A \x00", "\x00 A \x00", "\x00 A \x00", "\x00 A \x00"},
	} {
		for _, op := range []struct{ name, want string }{{"trim", tc.both}, {"trimleft", tc.left}, {"trimright", tc.right}} {
			if got := Transform(op.name, tc.input); got != op.want {
				t.Errorf("%s input=%x got=%x want=%x", op.name, tc.input, got, op.want)
			}
		}
	}
	input := "\v\f" + strings.Repeat("\xff中 \x00", 32768) + "\r\n"
	if got := Transform("trim", input); got != input[2:len(input)-2] {
		t.Error("trim changed long binary interior")
	}
}

func TestTrimTransformParsedDetection(t *testing.T) {
	for _, detect := range []bool{false, true} {
		e := chainEngine(t, `SecRule ARGS:q "@streq c2a041c2a0" "id:unicode,phase:2,pass,noscore,t:trim,t:hexEncode,setvar:tx.unicode=1"
SecRule ARGS:q "@streq 41" "id:bad,phase:2,pass,noscore,t:trim,t:hexEncode,setvar:tx.leak=1"
SecRule ARGS:r "@streq 410c" "id:left,phase:2,pass,noscore,t:trimLeft,t:hexEncode,setvar:tx.left=1"
SecRule ARGS:r "@streq 0b41" "id:right,phase:2,pass,noscore,t:trimRight,t:hexEncode,setvar:tx.right=1"`)
		tr := tx.New()
		tr.Args.Add("q", "\u00a0A\u00a0", "get")
		tr.Args.Add("r", "\vA\f", "get")
		if detect {
			e.Detect(tr, 2, nil)
		} else {
			e.Evaluate(tr, 2)
		}
		if tr.GetTX("unicode") != "1" || tr.GetTX("left") != "1" || tr.GetTX("right") != "1" || tr.GetTX("leak") != "" || len(tr.Findings()) != 3 {
			t.Errorf("detect=%t TX=%v findings=%v", detect, tr.TX, tr.Findings())
		}
	}
}
