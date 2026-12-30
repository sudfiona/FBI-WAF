package rules

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestBase64ExtendedTransform(t *testing.T) {
	for _, tc := range []struct{ name, input, want string }{
		{"empty", "", ""},
		{"plain", "cHJpdmF0ZQ==", "private"},
		{"unpad", "cHJpdmF0ZQ", "private"},
		{"decorated", "cH!JpdmF0ZQ==", "private"},
		{"spaces", "c H\tJp\rdm\nF0ZQ==", "private"},
		{"raw bytes", "cH\x00\xffJpdmF0ZQ==", "private"},
		{"mixed alphabet", "+/-_", "\xfb\xff\xbf"},
		{"std alphabet", "+///", "\xfb\xff\xff"},
		{"url alphabet", "-___", "\xfb\xff\xff"},
		{"one sextet", "A", ""},
		{"partial last sextet", "YWJjA", "abc"},
		{"upstream final 9 quirk", "AAAA9", ""},
		{"upstream final 9 with junk", "AAAA9!", "\x00\x00\x00"},
		{"ordinary leftover sextet", "AAAA8", "\x00\x00\x00"},
		{"nonzero tail bits", "YR", "a"},
		{"invalid only", "!\x00\xff ", ""},
		{"padding only", "===", ""},
		{"odd padding rejection", "AAAAA=", ""},
		{"odd padding original next", "AAAAA=!", ""},
		{"padding skipped", "YQ=Yg", "a\x06 "},
		{"padding not segments", "YQ==Yg==", "a\x06 "},
		{"padding between sextets", "Y=Q", ""},
		{"early padding", "=YQ", "a"},
		{"padding valid triple", "YWJ=", "ab"},
		{"one layer", "Y0hKcGRtRjBaUT09", "cHJpdmF0ZQ=="},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Transform("base64decodeext", tc.input)
			if got != tc.want {
				t.Fatalf("ext(%q)=%q want %q", tc.input, got, tc.want)
			}
			if len(got) > len(tc.input) {
				t.Fatal("decoder expanded input")
			}
		})
	}
	if got := ApplyTransforms([]string{"base64decodeext", "base64decodeext"}, "Y0hKcGRtRjBaUT09"); got != "private" {
		t.Fatalf("explicit second layer=%q", got)
	}
	if got := Transform("base64decodeext", strings.Repeat("YW!Jj", 20000)); got != strings.Repeat("abc", 20000) {
		t.Fatalf("large mixed result len=%d", len(got))
	}
}

func TestBase64OrdinaryTransformPreserved(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"cHJpdmF0ZQ==", "private"}, {"cHJpdmF0ZQ", "private"},
		{"cH!JpdmF0ZQ==", "cH!JpdmF0ZQ=="}, {"A", "A"},
		{"-___", "-___"}, {" ", " "},
	} {
		if got := Transform("base64decode", tc.input); got != tc.want {
			t.Errorf("ordinary(%q)=%q want %q", tc.input, got, tc.want)
		}
	}
	input := make([]byte, 256)
	for i := range input {
		input[i] = byte(i)
	}
	encoded := Transform("base64encode", string(input))
	if want := base64.StdEncoding.EncodeToString(input); encoded != want {
		t.Fatal("standard encoding changed")
	}
	for _, name := range []string{"base64decode", "base64decodeext"} {
		if got := Transform(name, encoded); got != string(input) {
			t.Errorf("%s lost binary bytes", name)
		}
	}
}
