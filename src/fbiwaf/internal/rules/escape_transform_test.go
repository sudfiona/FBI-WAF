package rules

import (
	"strings"
	"testing"
)

func TestEscapeTransforms(t *testing.T) {
	for _, tc := range []struct{ name, input, js, ansi string }{
		{"empty", "", "", ""},
		{"plain", "目录\x00\xff", "目录\x00\xff", "目录\x00\xff"},
		{"named", `\a\b\f\n\r\t\v`, "\a\b\f\n\r\t\v", "\a\b\f\n\r\t\v"},
		{"quotes", `\?\'\"\\`, "?'\"\\", "?'\"\\"},
		{"unknown", `pr\ivate\q\8\9`, "privateq89", "privateq89"},
		{"trailing", "tail\\", "tail\\", "tail\\"},
		{"hex", `\x41\x4a\xff`, "AJ\xff", "AJ\xff"},
		{"upper hex prefix", `\X41`, "X41", "A"},
		{"malformed hex", `\x4z\x4\x\XGG`, "x4zx4xXGG", "x4zx4xXGG"},
		{"unicode", `\u0070\u0072ivate`, "private", "u0070u0072ivate"},
		{"unicode low byte", `\u4e2d\uD800\u00ff`, "-\x00\xff", "u4e2duD800u00ff"},
		{"fullwidth", `\uff01\uFF50\uff5e\uff00\uff5f`, "!p~\x00_", "uff01uFF50uff5euff00uff5f"},
		{"upper unicode prefix", `\U0041`, "U0041", "U0041"},
		{"malformed unicode", `\u00zz\u41\u\x41`, "u00zzu41uA", "u00zzu41uA"},
		{"octal", `\160\162ivate`, "private", "private"},
		{"octal widths", `\0\7\12\1234\378`, "\x00\a\nS4\x1f8", "\x00\a\nS4\x1f8"},
		{"octal overflow", `\400\777`, " 0?7", "\x00\xff"},
		{"single pass", `\\x41`, `\x41`, `\x41`},
		{"slash overlap", `\x5cx41`, `\x41`, `\x41`},
		{"raw escaped byte", "\\\xff", "\xff", "\xff"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, variant := range []struct{ name, want string }{{"jsdecode", tc.js}, {"escapeseqdecode", tc.ansi}} {
				got := Transform(variant.name, tc.input)
				if got != variant.want {
					t.Errorf("%s(%q)=%q want %q", variant.name, tc.input, got, variant.want)
				}
				if len(got) > len(tc.input) {
					t.Fatal("escape decode expanded input")
				}
			}
		})
	}
}

func TestEscapeTransformExplicitLayers(t *testing.T) {
	for _, name := range []string{"jsdecode", "escapeseqdecode"} {
		if got := ApplyTransforms([]string{name, name}, `\\x41`); got != "A" {
			t.Errorf("%s explicit second decode=%q", name, got)
		}
		if got := Transform(name, strings.Repeat(`\160\x72\ivate\\`, 20000)); got != strings.Repeat("private\\", 20000) {
			t.Errorf("%s large result len=%d", name, len(got))
		}
	}
}
