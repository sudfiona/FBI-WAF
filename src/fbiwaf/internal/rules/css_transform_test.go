package rules

import (
	"fmt"
	"strings"
	"testing"
)

func TestCSSDecode(t *testing.T) {
	for _, tc := range []struct{ name, input, want string }{
		{"empty", "", ""},
		{"plain bytes", "目录\x00\xff", "目录\x00\xff"},
		{"word", `\70\72\69\76\61\74\65`, "private"},
		{"one hex digit", "\\a!", "\x0a!"},
		{"two hex digits", `\4A\4f`, "JO"},
		{"three digits low byte", `\141`, "A"},
		{"four digits low byte", `\1234`, "4"},
		{"fullwidth", `\ff01\FF1C\ff5e\ff00\ff5f`, "!<~\x00_"},
		{"fullwidth leading zero", `\0ff1c\00fF1c`, "<<"},
		{"not fullwidth", `\1ff1c\10ff1c\ffffff`, "\x1c\x1c\xff"},
		{"six hex maximum", `\0000412`, "A2"},
		{"one whitespace", "\\41 \t!", "A\t!"},
		{"non ASCII space retained", "\\41\u00a0!", "A\u00a0!"},
		{"line continuation", "left\\\nright", "leftright"},
		{"CR is not continuation", "left\\\r\nright", "left\r\nright"},
		{"unknown slash removed", `\q\z\!`, "qz!"},
		{"trailing slash removed", "private\\", "private"},
		{"escaped slash single pass", `\\41`, `\41`},
		{"decoded slash single pass", `\5c 41`, `\41`},
		{"not JS unicode", `\u0041`, "u0041"},
		{"not C hex prefix", `\x41`, "x41"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Transform("cssdecode", tc.input); got != tc.want {
				t.Fatalf("cssDecode(%q)=%q want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestCSSDecodeBoundaries(t *testing.T) {
	for _, whitespace := range []byte{' ', '\t', '\n', '\v', '\f', '\r'} {
		input := "\\41" + string([]byte{whitespace, whitespace}) + "!"
		if got := Transform("cssdecode", input); got != "A"+string(whitespace)+"!" {
			t.Fatalf("space %x: %q", whitespace, got)
		}
	}
	for n := 0; n <= 65535; n++ {
		want := byte(n)
		if n >= 0xff01 && n <= 0xff5e {
			want += 0x20
		}
		for _, input := range []string{fmt.Sprintf("\\%x!", n), fmt.Sprintf("\\%04X!", n), fmt.Sprintf("\\%05x!", n), fmt.Sprintf("\\%06X!", n)} {
			if got := Transform("cssdecode", input); got != string([]byte{want, '!'}) {
				t.Fatalf("numeric %q=%q want %x21", input, got, want)
			}
		}
	}
	if got := ApplyTransforms([]string{"cssdecode", "cssdecode"}, `\5c 41`); got != "A" {
		t.Fatalf("explicit second layer=%q", got)
	}
	for _, tc := range []struct{ input, want string }{
		{strings.Repeat(`\000041`, 20000), strings.Repeat("A", 20000)},
		{"\\" + strings.Repeat("f", 100000), "\xff" + strings.Repeat("f", 99994)},
		{strings.Repeat("\\\n", 100000), ""},
	} {
		got := Transform("cssdecode", tc.input)
		if got != tc.want || len(got) > len(tc.input) {
			t.Fatalf("long input mismatch: in=%d out=%d want=%d", len(tc.input), len(got), len(tc.want))
		}
	}
}
