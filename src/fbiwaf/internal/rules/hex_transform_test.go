package rules

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestHexEncodeStandardAndAlias(t *testing.T) {
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	for _, name := range []string{"hexencode", "hextencode"} {
		for _, input := range []string{"", "private", "\x00A\x0f", "中文", string(all)} {
			got := Transform(name, input)
			if want := hex.EncodeToString([]byte(input)); got != want {
				t.Errorf("%s(%q)=%q want %q", name, clip(input), clip(got), clip(want))
			}
			if len(got) != len(input)*2 {
				t.Errorf("%s encoded width=%d want %d", name, len(got), len(input)*2)
			}
			if roundtrip := ApplyTransforms([]string{name, "hexdecode"}, input); roundtrip != input {
				t.Errorf("%s roundtrip lost bytes", name)
			}
		}
	}
}

func TestSQLHexDecode(t *testing.T) {
	for _, tc := range []struct{ name, input, want string }{
		{"empty", "", ""},
		{"literal", "0x70726976617465", "private"},
		{"inline", "left 0x70726976617465 right", "left private right"},
		{"upper", "0X414a4F", "AJO"},
		{"multiple", "0x41,0X42/0x43", "A,B/C"},
		{"odd", "0x414", "A4"},
		{"trailing malformed", "0x41z0x42", "AzB"},
		{"incomplete", "0x0 0Xf 0x 0Xzz", "0x0 0Xf 0x 0Xzz"},
		{"binary", "0x0001ff80", "\x00\x01\xff\x80"},
		{"single pass", "0x30783431", "0x41"},
		{"no prefix", "414243", "414243"},
		{"overlap", "00x41420x43", "0ABC"},
		{"prefix boundary not needed", "word0x41word", "wordAword"},
		{"unicode opaque", "目录\x00\xff0x41", "目录\x00\xffA"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Transform("sqlhexdecode", tc.input)
			if got != tc.want {
				t.Fatalf("sqlHexDecode(%q)=%q want %q", tc.input, got, tc.want)
			}
			if len(got) > len(tc.input) {
				t.Fatal("SQL decode expanded input")
			}
		})
	}
	if got := ApplyTransforms([]string{"sqlhexdecode", "sqlhexdecode"}, "0x30783431"); got != "A" {
		t.Fatalf("explicit second layer=%q", got)
	}
	if got := Transform("sqlhexdecode", strings.Repeat("x0x41z", 50000)); got != strings.Repeat("xAz", 50000) {
		t.Fatalf("large SQL result len=%d", len(got))
	}
	// Keep the historical typo as the existing generic decoder, not a SQL alias.
	if got := Transform("sqllhexdecode", "4142"); got != "AB" {
		t.Fatalf("legacy generic decoder changed: %q", got)
	}
	if got := Transform("sqlhexdecode", "4142"); got != "4142" {
		t.Fatalf("SQL decoder must require 0x prefix: %q", got)
	}
}
