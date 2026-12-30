package rules

import (
	"regexp"
	"testing"
)

// TestPrefilterEscapeSoundness permanently guards against G8:
// hex (\xNN), unicode (\uNNNN), and literal quote (\Q...\E) escapes must
// never cause false-negative prefilter suppression.
func TestPrefilterEscapeSoundness(t *testing.T) {
	cases := []struct {
		name      string
		pattern   string
		payload   string
		wantGated bool
	}{
		{
			name:      "fastjson hex double quote escape",
			pattern:   `(?i)\x22@type\x22`,
			payload:   `{"@type":"com.sun.rowset.JdbcRowSetImpl"}`,
			wantGated: true,
		},
		{
			name:      "xss hex angle brackets",
			pattern:   `(?i)\x3cscript\x3e`,
			payload:   `<SCRIPT>alert(1)</SCRIPT>`,
			wantGated: true,
		},
		{
			name:      "quote literal escape block",
			pattern:   `\Q"@type"\E\s*:`,
			payload:   `{"@type": "java.net.InetAddress"}`,
			wantGated: true,
		},
		{
			name:      "hex escape inside alternation",
			pattern:   `(?i)(\x22@type\x22|\x22autoType\x22)`,
			payload:   `{"autoType":true}`,
			wantGated: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			re, err := regexp.Compile(tc.pattern)
			if err != nil {
				t.Fatalf("regexp.Compile failed: %v", err)
			}
			if !re.MatchString(tc.payload) {
				t.Fatalf("sanity check failed: regexp does not match payload")
			}
			pf := extractPrefilter(tc.pattern)
			if tc.wantGated && !pf.usable() {
				t.Fatalf("expected pattern %q to produce a usable prefilter", tc.pattern)
			}
			if !pf.hit(tc.payload) {
				t.Fatalf("UNSOUND PREFILTER: pattern %q suppressed valid payload %q (clauses=%+v)", tc.pattern, tc.payload, pf.clauses)
			}
		})
	}
}
