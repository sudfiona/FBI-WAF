package config

import (
	"strings"
	"testing"
)

func TestTamperGlobValidationAndMatching(t *testing.T) {
	validPatterns := make([]string, 64)
	for i := range validPatterns {
		validPatterns[i] = "/valid/*"
	}
	if err := ValidateTamperGlobs(validPatterns); err != nil {
		t.Fatal(err)
	}
	if err := ValidateTamperGlobs(append(validPatterns, "/extra")); err == nil {
		t.Fatal("65 valid patterns accepted")
	}
	if err := ValidateTamperGlobs([]string{"/" + strings.Repeat("a", 1023)}); err != nil {
		t.Fatal("exact 1024 byte pattern rejected:", err)
	}
	if err := ValidateTamperGlobs([]string{"/" + strings.Repeat("中", 342)}); err == nil {
		t.Fatal("multibyte pattern above byte cap accepted")
	}
	for _, patterns := range [][]string{nil, {}, {"/static/*", "/中文/[首尾]?.html", "/exact.html"}} {
		if err := ValidateTamperGlobs(patterns); err != nil {
			t.Fatal(err)
		}
	}
	for _, patterns := range [][]string{{""}, {"*.html"}, {"/bad["}, {"/a\\b"}, {"/**"}, {"/a/../b"}, {"/a/./b"}, {"/a#b"}, {"/a\x00"}, {"/" + string([]byte{0xff})}, {"/" + strings.Repeat("a", 1024)}, make([]string, 65)} {
		if err := ValidateTamperGlobs(patterns); err == nil {
			t.Fatalf("invalid scope accepted: %q", patterns)
		}
		c := baseConfig()
		c.Sites[0].TamperGlob = patterns
		if err := Validate(c); err == nil {
			t.Fatalf("invalid scope passed whole configuration: %q", patterns)
		}
	}
	for _, tc := range []struct {
		patterns []string
		path     string
		want     bool
	}{
		{nil, "/any/depth", true}, {[]string{"/static/*"}, "/static/a.html", true},
		{[]string{"/static/*"}, "/static/sub/a.html", false}, {[]string{"/static/*"}, "/STATIC/a.html", false},
		{[]string{"/static/*"}, "/static/sub/../index.html", false},
		{[]string{"/中文/?.html"}, "/中文/首.html", true}, {[]string{"/a[0-9].js"}, "/a1.js", true},
		{[]string{"/%61.html"}, "/a.html", false}, {[]string{"/bad["}, "/bad", false},
	} {
		if got := TamperPathInScope(tc.patterns, tc.path); got != tc.want {
			t.Fatalf("%q / %q = %v want %v", tc.patterns, tc.path, got, tc.want)
		}
	}
}
