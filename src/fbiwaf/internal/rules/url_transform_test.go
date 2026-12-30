package rules

import (
	"strings"
	"testing"
)

func TestURLTransforms(t *testing.T) {
	for _, tc := range []struct{ name, input, plain, uni string }{
		{"empty", "", "", ""},
		{"plus", "a+b%2Bc", "a b+c", "a b+c"},
		{"ascii", "%41%4a%4F", "AJO", "AJO"},
		{"u lower", "%u0070%u0072ivate", "%u0070%u0072ivate", "private"},
		{"u upper", "%U0041%u004a", "%U0041%u004a", "AJ"},
		{"fullwidth", "%uff01%uFF50%uff5e%uff00%uff5f", "%uff01%uFF50%uff5e%uff00%uff5f", "!p~\x00_"},
		{"low byte", "%u4e2d%uD800%u00ff", "%u4e2d%uD800%u00ff", "-\x00\xff"},
		{"nul and bytes", "%00%FF%80", "\x00\xff\x80", "\x00\xff\x80"},
		{"utf8 escapes", "%E7%9B%AE", "目", "目"},
		{"malformed prefix", "%zz%41+%4G%42%", "%zzA %4GB%", "%zzA %4GB%"},
		{"invalid unicode", "%uZZZZ%41%U00%42", "%uZZZZA%U00B", "%uZZZZA%U00B"},
		{"overlap", "%%41%u%41%u0041", "%A%uA%u0041", "%A%uAA"},
		{"single pass percent", "%2541%25u0042", "%41%u0042", "%41%u0042"},
		{"single pass plus", "%2b+%252b", "+ %2b", "+ %2b"},
		{"truncated", "%u%U0%0%", "%u%U0%0%", "%u%U0%0%"},
		{"literal bytes", "目录\x00\xff", "目录\x00\xff", "目录\x00\xff"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, variant := range []struct{ name, want string }{{"urldecode", tc.plain}, {"urldecodeuni", tc.uni}} {
				got := Transform(variant.name, tc.input)
				if got != variant.want {
					t.Errorf("%s(%q) = %q want %q", variant.name, tc.input, got, variant.want)
				}
				if len(got) > len(tc.input) {
					t.Fatal("decode expanded input")
				}
			}
		})
	}
}

func TestURLTransformExplicitLayers(t *testing.T) {
	input := "%25u0070%2572ivate"
	if got := ApplyTransforms([]string{"urldecodeuni"}, input); got != "%u0070%72ivate" {
		t.Fatalf("single layer: %q", got)
	}
	if got := ApplyTransforms([]string{"urldecodeuni", "urldecodeuni"}, input); got != "private" {
		t.Fatalf("two layers: %q", got)
	}
	if got := ApplyTransforms([]string{"urldecode", "urldecode"}, input); got != "%u0070rivate" {
		t.Fatalf("plain never decodes u: %q", got)
	}
	input = strings.Repeat("%zz%41+%uFF50%", 20000)
	if got := Transform("urldecodeuni", input); got != strings.Repeat("%zzA p%", 20000) {
		t.Fatalf("large mixed result len=%d", len(got))
	}
}
