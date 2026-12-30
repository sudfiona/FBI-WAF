package rules

import (
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestWhitespaceTransformByteContracts(t *testing.T) {
	for _, tc := range []struct{ input, compress, remove string }{
		{"", "", ""},
		{" \t\n\v\f\r", " ", ""},
		{"\tA\v\fB\r", " A B ", "AB"},
		{"A B", "A B", "AB"},
		{"\u00a0A\u00a0", "\u00a0A\u00a0", "A"},
		{"\u0085A\u3000", "\u0085A\u3000", "\x85A\u3000"},
		{"\xc2A\xa0!\xc2\xa1", "\xc2A\xa0!\xc2\xa1", "A!\xa1"},
		{" \xff\x00\x80\t \xc3\xa9 ", " \xff\x00\x80 \xc3\xa9 ", "\xff\x00\x80\xc3\xa9"},
	} {
		for _, op := range []struct{ name, want string }{{"compresswhitespace", tc.compress}, {"removewhitespace", tc.remove}} {
			if got := Transform(op.name, tc.input); got != op.want {
				t.Errorf("%s input=%x got=%x want=%x", op.name, tc.input, got, op.want)
			}
		}
	}
	long := strings.Repeat("\xff\x00 \t\u3000", 32768)
	if got := Transform("compresswhitespace", long); got != strings.Repeat("\xff\x00 \u3000", 32768) {
		t.Error("compress changed long binary stream")
	}
	if got := Transform("removewhitespace", long); got != strings.Repeat("\xff\x00\u3000", 32768) {
		t.Error("remove changed long binary stream")
	}
}

func TestWhitespaceTransformParsedDetection(t *testing.T) {
	for _, detect := range []bool{false, true} {
		e := chainEngine(t, `SecRule ARGS:q "@streq 204120" "id:compress,phase:2,t:compressWhitespace,t:hexEncode,pass,noscore,setvar:tx.compress=1"
SecRule ARGS:q "@streq 41" "id:bad,phase:2,t:compressWhitespace,t:hexEncode,pass,noscore,setvar:tx.bad=1"
SecRule ARGS:r "@streq 8541a1" "id:remove,phase:2,t:removeWhitespace,t:hexEncode,pass,noscore,setvar:tx.remove=1"`)
		tr := tx.New()
		tr.Args.Add("q", "\tA\n", "get")
		tr.Args.Add("r", "\xc2\x85 A\xc2\xa1", "get")
		if detect {
			e.Detect(tr, 2, nil)
		} else {
			e.Evaluate(tr, 2)
		}
		if tr.GetTX("compress") != "1" || tr.GetTX("remove") != "1" || tr.GetTX("bad") != "" || len(tr.Findings()) != 2 {
			t.Errorf("detect=%t TX=%v findings=%v", detect, tr.TX, tr.Findings())
		}
	}
}
