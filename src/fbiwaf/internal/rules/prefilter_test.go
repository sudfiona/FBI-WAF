package rules

import (
	"reflect"
	"regexp"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestPrefilterRegexSoundness(t *testing.T) {
	for _, tc := range []struct{ pattern, input string }{
		{`(?i)select`, "ſelect"}, {`(?i)track`, "tracK"},
		{`(?is)SELECT`, "select"}, {`(?mi)^SELECT$`, "select"},
		{`(?i:SELECT)`, "select"}, {`abc(?i)DEF`, "abcdef"},
		{`abc(?i:DEF)ghi`, "abcdeFghi"}, {`(?i)abc(?-i)DEF`, "AbcDEF"},
		{`(?i)[s]elect`, "ſelect"}, {`(?i)[k]ey`, "Key"},
		{`\x41bc`, "Abc"}, {`\x{41}bc`, "Abc"}, {`\141bc`, "abc"},
		{`\Q.*\E`, ".*"}, {`\Qab?cd\E`, "ab?cd"},
		{`hello\nworld`, "hello\nworld"}, {`foo\tbar`, "foo\tbar"},
		{`(?:ab|)cd`, "cd"}, {`(?:ab){0,3}cd`, "cd"},
		{`ab界?`, "ab"}, {`ab界*cd`, "abcd"},
		{`(?:abc|def)+`, "abcdef"}, {`(?s)ab.*cd`, "ab\ncd"},
		{`(?P<token>ab[c-f])`, "abc"}, {`[[:alpha:]]+token`, "ztoken"},
		{`(?i)ſelect`, "SELECT"}, {`(?i)Key`, "KEY"},
		{`\x{fffd}token`, "\xfftoken"},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			re := regexp.MustCompile(tc.pattern)
			if !re.MatchString(tc.input) {
				t.Fatalf("broken fixture input=%q", tc.input)
			}
			p := extractPrefilter(tc.pattern)
			if !p.hit(tc.input) {
				t.Errorf("prefilter rejected real match: input=%q gate=%+v", tc.input, p)
			}
			e := New(Options{})
			for _, name := range []string{"rx", "rxglobal"} {
				got, caps := e.matchOp(OpSpec{Name: name, Arg: tc.pattern, lits: p}, tc.input, tx.New())
				if !got || !reflect.DeepEqual(caps, re.FindStringSubmatch(tc.input)) {
					t.Errorf("%s lost match/capture: got=%t caps=%q want=%q", name, got, caps, re.FindStringSubmatch(tc.input))
				}
			}
		})
	}
}

func TestPrefilterNecessaryClausesAndInertBranches(t *testing.T) {
	for _, tc := range []struct {
		pattern, miss string
	}{
		{`abc.*def`, "abc"}, {`(?:alpha|bravo)`, "charlie"},
		{`[;&]token`, "token"}, {`(?i)select`, "innocent"},
		{`(?:alpha){2,4}`, "bravo"}, {`ab界cd`, "ab"},
		{`(?i)select`, "普通中文请求"}, {`(?i)select`, "ordinary\xffrequest"},
	} {
		p := extractPrefilter(tc.pattern)
		if !p.usable() || p.hit(tc.miss) {
			t.Errorf("lost useful necessary gate: pattern=%s miss=%q gate=%+v", tc.pattern, tc.miss, p)
		}
	}
	for _, pattern := range []string{`.*`, `abc|.*`, `(?:abc)?`, `(?:abc){0,2}`, `(?:abc|)`, `(`} {
		p := extractPrefilter(pattern)
		if p.usable() || !p.hit("") {
			t.Errorf("open/invalid branch must remain inert: pattern=%s gate=%+v", pattern, p)
		}
	}
	if p := opPrefilter("streq", "abc"); p.usable() {
		t.Fatal("non-regex operator acquired regex gate")
	}
}

func BenchmarkPrefilterASCII(b *testing.B) {
	for _, pattern := range []string{`(?i)(?:select|union|sleep)`, `(?:alpha|bravo).*token`} {
		b.Run(pattern, func(b *testing.B) {
			p := extractPrefilter(pattern)
			input := "ordinary-request-with-no-required-text"
			b.ReportAllocs()
			for b.Loop() {
				if p.hit(input) {
					b.Fatal("unexpected gate hit")
				}
			}
		})
	}
}

func TestPrefilterClauseBudgets(t *testing.T) {
	// Dropping AND constraints is safe. Dropping OR choices is not.
	var alternatives, required []string
	for i := 0; i < 60; i++ {
		word := "word" + string(rune('A'+i/26)) + string(rune('a'+i%26))
		alternatives = append(alternatives, word)
		required = append(required, word)
	}
	for _, pattern := range []string{
		"(?:" + strings.Join(alternatives, "|") + ")",
		strings.Join(required, ".*"),
	} {
		p := extractPrefilter(pattern)
		if len(p.clauses) > maxClauses {
			t.Fatal("AND budget exceeded")
		}
		for _, clause := range p.clauses {
			if len(clause) > maxLiterals {
				t.Fatal("OR budget exceeded")
			}
		}
		re := regexp.MustCompile(pattern)
		for _, input := range append(alternatives, strings.Join(required, "")) {
			if re.MatchString(input) && !p.hit(input) {
				t.Fatalf("budget discarded an accepted branch: %q", input)
			}
		}
	}
}
