package rules

import (
	"strings"
	"testing"
)

func TestPathTransforms(t *testing.T) {
	cases := []struct{ name, input, unix, win string }{
		{"empty", "", "", ""},
		{"root", "///", "/", "/"},
		{"absolute", "/a//b/./../c", "/a/c", "/a/c"},
		{"root clamp", "/../../a/../", "/", "/"},
		{"relative", "a//b/../c", "a/c", "a/c"},
		{"relative parents", "../a/../../b", "../../b", "../../b"},
		{"parents only", "../../../", "../../../", "../../../"},
		{"empty reduction", "a/..", "", ""},
		{"dot", ".", "", ""},
		{"dot trailing", "./", "", ""},
		{"trailing", "a/b/../", "a/", "a/"},
		{"final dot", "a/.", "a", "a"},
		{"ordinary dots", "a/win.ini../.../.hidden", "a/win.ini../.../.hidden", "a/win.ini../.../.hidden"},
		{"backslash", `a\b\..\c\`, `a\b\..\c\`, "a/c/"},
		{"mixed", `/a\b/../c`, "/c", "/a/c"},
		{"win root", `\..\a\`, `\..\a\`, "/a/"},
		{"drive treated as segment", `C:\a\..\b`, `C:\a\..\b`, "C:/b"},
		{"no url decoding", "/%2e%2e/%2f/%5c/", "/%2e%2e/%2f/%5c/", "/%2e%2e/%2f/%5c/"},
		{"unicode", "目录/../文件/", "文件/", "文件/"},
		{"opaque bytes", "a/../\x00\xff/", "\x00\xff/", "\x00\xff/"},
	}
	for _, name := range []string{"normalizepath", "normalisepath", "normalizepathwin", "normalisepathwin", "normalisepathwin32"} {
		t.Run(name, func(t *testing.T) {
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					want := tc.unix
					if strings.Contains(name, "win") {
						want = tc.win
					}
					got := Transform(name, tc.input)
					if got != want {
						t.Fatalf("Transform(%q, %q) = %q, want %q", name, tc.input, got, want)
					}
					if again := Transform(name, got); again != got {
						t.Fatalf("not idempotent: %q -> %q", got, again)
					}
					if len(got) > len(tc.input) {
						t.Fatal("path transform expanded input")
					}
				})
			}
		})
	}
}

func TestPathTransformChainOrderAndLargeInput(t *testing.T) {
	input := "%2fa%2f..%2fb%2f"
	if got := ApplyTransforms([]string{"urldecode", "normalizepath"}, input); got != "/b/" {
		t.Fatalf("decode then normalize = %q", got)
	}
	if got := ApplyTransforms([]string{"normalizepath", "urldecode"}, input); got != "/a/../b/" {
		t.Fatalf("normalize then decode = %q", got)
	}
	for _, name := range []string{"normalizepath", "normalizepathwin"} {
		if got := Transform(name, strings.Repeat("a/../", 20000)+"end/"); got != "end/" {
			t.Fatalf("large reduction len=%d", len(got))
		}
		if got := Transform(name, strings.Repeat("../", 20000)+"end/"); got != strings.Repeat("../", 20000)+"end/" {
			t.Fatalf("large leading parents len=%d", len(got))
		}
	}
}
