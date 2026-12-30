package rules

import (
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestCaseTransformPreservesNonASCIIBytes(t *testing.T) {
	for _, tc := range []struct{ input, lower, upper string }{
		{"", "", ""},
		{"AbC Zz09@[]`{}", "abc zz09@[]`{}", "ABC ZZ09@[]`{}"},
		{"ÉéKſΣσςİı", "ÉéKſΣσςİı", "ÉéKſΣσςİı"},
		{"A\xff\xc0\x80z\x00B", "a\xff\xc0\x80z\x00b", "A\xff\xc0\x80Z\x00B"},
		{"中文Ab防护", "中文ab防护", "中文AB防护"},
		{"e\u0301É", "e\u0301É", "E\u0301É"},
	} {
		for _, op := range []struct{ name, want string }{{"lowercase", tc.lower}, {"uppercase", tc.upper}} {
			if got := Transform(op.name, tc.input); got != op.want || len(got) != len(tc.input) {
				t.Errorf("%s input=%x got=%x want=%x", op.name, tc.input, got, op.want)
			}
		}
	}
	for _, name := range []string{"lowercase", "uppercase"} {
		input := strings.Repeat("\xffÉ中\x00", 32768) + "Az"
		want := input[:len(input)-2] + "az"
		if name == "uppercase" {
			want = input[:len(input)-2] + "AZ"
		}
		if got := Transform(name, input); got != want {
			t.Errorf("%s changed long byte stream", name)
		}
	}
}

func TestCaseTransformParsedDetection(t *testing.T) {
	for _, detect := range []bool{false, true} {
		e := chainEngine(t, `SecRule ARGS:q "@streq ff61e284aa" "id:raw,phase:2,pass,noscore,t:lowercase,t:hexEncode,setvar:tx.raw=1"
SecRule ARGS:q "@contains k" "id:bad,phase:2,pass,noscore,t:lowercase,setvar:tx.leak=1"`)
		tr := tx.New()
		tr.Args.Add("q", "\xffAK", "get")
		if detect {
			e.Detect(tr, 2, nil)
		} else {
			e.Evaluate(tr, 2)
		}
		if tr.GetTX("raw") != "1" || tr.GetTX("leak") != "" || len(tr.Findings()) != 1 {
			t.Errorf("detect=%t TX=%v findings=%v", detect, tr.TX, tr.Findings())
		}
	}
}
