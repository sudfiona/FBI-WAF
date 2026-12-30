package rules

import (
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestParityTransformBytes(t *testing.T) {
	for _, tc := range []struct{ input, even, odd string }{
		{"", "", ""},
		{"\x00\x01\x02\x03\x7f", "\x00\x81\x82\x03\xff", "\x80\x01\x02\x83\x7f"},
		{"\x80\x81\x82\x83\xff", "\x80\x01\x02\x83\x7f", "\x00\x81\x82\x03\xff"},
		{"ABC xyz", "AB\xc3\xa0x\xf9\xfa", "\xc1\xc2C \xf8yz"},
		{"\xc2\xa0\xe3\x80\x80\xff\x00", "\xc2\x20\xe3\x80\x80\x7f\x00", "\x42\xa0\x63\x00\x00\xff\x80"},
	} {
		for _, op := range []struct{ name, want string }{{"parityeven7bit", tc.even}, {"parityodd7bit", tc.odd}} {
			if got := Transform(op.name, tc.input); got != op.want {
				t.Errorf("%s in=%x got=%x want=%x", op.name, tc.input, got, op.want)
			}
		}
	}
	for _, op := range []struct{ name, want string }{{"parityeven7bit", "\x80\x01\x7f\x00"}, {"parityodd7bit", "\x00\x81\xff\x80"}} {
		if got := Transform(op.name, strings.Repeat("\x80\x81\xff\x00", 65536)); got != strings.Repeat(op.want, 65536) {
			t.Errorf("%s long binary output mismatch", op.name)
		}
	}
	// The pinned upstream counts the original high bit too: repeats are not
	// generally idempotent and must run for every explicit transform action.
	if got := ApplyTransforms([]string{"parityeven7bit", "parityeven7bit"}, "\x81"); got != "\x81" {
		t.Errorf("repeated even=%x want=81", got)
	}
}

func TestParityTransformParsedDetection(t *testing.T) {
	for _, detect := range []bool{false, true} {
		e := chainEngine(t, `SecRule ARGS:q "@streq 80017f00" "id:even,phase:2,t:parityEven7bit,t:hexEncode,pass,noscore,setvar:tx.even=1"
SecRule ARGS:q "@streq 0081ff80" "id:odd,phase:2,t:parityOdd7bit,t:hexEncode,pass,noscore,setvar:tx.odd=1"
SecRule ARGS:q "@streq 8081ff00" "id:bad,phase:2,t:parityEven7bit,t:hexEncode,pass,noscore,setvar:tx.bad=1"`)
		tr := tx.New()
		tr.Args.Add("q", "\x80\x81\xff\x00", "get")
		if detect {
			e.Detect(tr, 2, nil)
		} else {
			e.Evaluate(tr, 2)
		}
		if tr.GetTX("even") != "1" || tr.GetTX("odd") != "1" || tr.GetTX("bad") != "" || len(tr.Findings()) != 2 {
			t.Errorf("detect=%t TX=%v findings=%v", detect, tr.TX, tr.Findings())
		}
	}
}
