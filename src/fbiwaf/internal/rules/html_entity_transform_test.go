package rules

import (
	"fmt"
	"html"
	"strings"
	"testing"
)

func TestHTMLEntityDecode(t *testing.T) {
	for _, tc := range []struct{ name, input, want string }{
		{"plain", "目录\x00\xff", "目录\x00\xff"},
		{"decimal", "&#112;&#114;&#105;&#118;&#97;&#116;&#101;", "private"},
		{"hex", "&#x70;&#X72;&#x69;&#x76;&#x61;&#x74;&#x65;", "private"},
		{"case insensitive names", "&LT;script&gT;&SoL;", "<script>/"},
		{"optional semicolon", "&lt/&#65!&#x42?", "</A!B?"},
		{"full token", "&ltest;&ampere;&lt7;&colonextra;", "&ltest;&ampere;&lt7;&colonextra;"},
		{"non ASCII names opaque", "&copy;&eacute;&NotEqualTilde;", "&copy;&eacute;&NotEqualTilde;"},
		{"low bytes", "&#0;&#128;&#256;&#xFF1C;&#xD800;", "\x00\x80\x00\x1c\x00"},
		{"non UTF8 names", "&nbsp;&SHY;", "\xa0\xad"},
		{"malformed", "& &# &#x &#x; &#; &; &#-1; &#+1; &#xg;", "& &# &#x &#x; &#; &; &#-1; &#+1; &#xg;"},
		{"numeric stops at invalid", "&#65z;&#x41g;", "Az;Ag;"},
		{"no recursion", "&amp;lt;&#38;#65;", "&lt;&#65;"},
		{"Linux long 64", "&#2147483648;&#9223372036854775806;&#9223372036854775807;&#9223372036854775808;", "\x00\xfe\xff\xff"},
		{"hex overflow", "&#x7ffffffffffffffe;&#x8000000000000000;", "\xfe\xff"},
		{"unknown then entity", "&unknown;&lt;&&#65;", "&unknown;<&A"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Transform("htmlentitydecode", tc.input); got != tc.want {
				t.Fatalf("htmlEntityDecode(%q)=%q want %q", tc.input, got, tc.want)
			}
			if got := Transform("htmldecode", tc.input); got != html.UnescapeString(tc.input) {
				t.Fatal("historical htmlDecode changed")
			}
		})
	}
}

func TestHTMLEntityDecodeLayersAndBounds(t *testing.T) {
	if got := ApplyTransforms([]string{"htmlentitydecode", "htmlentitydecode"}, "&amp;lt;"); got != "<" {
		t.Fatalf("explicit layers=%q", got)
	}
	for n := 0; n <= 65535; n++ {
		for _, input := range []string{fmt.Sprintf("&#%d;", n), fmt.Sprintf("&#x%X;", n)} {
			if got := Transform("htmlentitydecode", input); got != string([]byte{byte(n)}) {
				t.Fatalf("numeric %q=%q", input, got)
			}
		}
	}
	for _, tc := range []struct{ input, want string }{
		{"&#" + strings.Repeat("0", 100000) + "65;", "A"},
		{"&#" + strings.Repeat("9", 100000) + ";", "\xff"},
		{"&" + strings.Repeat("a", 100000) + ";&lt;", "&" + strings.Repeat("a", 100000) + ";<"},
		{strings.Repeat("&amp;lt;", 20000), strings.Repeat("&lt;", 20000)},
	} {
		got := Transform("htmlentitydecode", tc.input)
		if got != tc.want || len(got) > len(tc.input) {
			t.Fatalf("long input mismatch: in=%d out=%d want=%d", len(tc.input), len(got), len(tc.want))
		}
	}
}
