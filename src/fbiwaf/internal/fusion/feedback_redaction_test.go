package fusion

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestFeedbackMalformedRedactionIdempotent(t *testing.T) {
	for _, raw := range []string{"/search?q=%zz", "/search?q=a;b", "/search?[redacted]", "/search?q=%zz#section", "/search?[redacted]#section", "/search?%5Bredacted%5D=", "/search?q=hello+world&token=private"} {
		t.Run("query/"+raw, func(t *testing.T) {
			once := redactURIQuery(raw)
			for i := 0; i < 8; i++ {
				if got := redactURIQuery(once); got != once {
					t.Fatalf("second redaction changed %q to %q", once, got)
				}
			}
		})
	}
	for _, raw := range []string{"q=%zz", "q=a;b", "[redacted unparseable body]", "%5Bredacted+unparseable+body%5D=", "q=hello+world&password=private"} {
		t.Run("form/"+raw, func(t *testing.T) {
			once := redactForm([]byte(raw))
			if got := redactForm(once); !bytes.Equal(got, once) {
				t.Fatalf("second redaction changed %q to %q", once, got)
			}
		})
	}
	// Preserve legacy malformed-input markers and keep ordinary encoded keys
	// distinct: normalizing both to one representation introduces label conflicts.
	if got := redactURIQuery("/search?[redacted]#section"); got != "/search?[redacted]#section" {
		t.Fatal(got)
	}
	if got := redactURIQuery("/search?%5Bredacted%5D="); got != "/search?%5Bredacted%5D=" {
		t.Fatal(got)
	}
	if got := string(redactForm([]byte("[redacted unparseable body]"))); got != "[redacted unparseable body]" {
		t.Fatal(got)
	}
	if got := string(redactForm([]byte("%5Bredacted+unparseable+body%5D="))); got != "%5Bredacted+unparseable+body%5D=" {
		t.Fatal(got)
	}
}

func TestFeedbackMalformedArchiveStableAcrossRecovery(t *testing.T) {
	// Equal creation timestamps may legitimately restore samples in ID order.
	// Compare all public fields by identity instead of incidental slice order.
	sampleJSON := func(samples []Sample) []byte {
		byID := make(map[string]Sample, len(samples))
		for _, sample := range samples {
			byID[sample.ID] = sample
		}
		raw, err := json.Marshal(byID)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, tc := range []struct{ name, uri, body, kind, otherURI, otherBody string }{
		{"query-percent", "/search?q=%zz", "", "", "/search?%5Bredacted%5D=", ""},
		{"query-semicolon", "/search?q=a;b", "", "", "/search?%5Bredacted%5D=", ""},
		{"query-fragment", "/search?q=%zz#section", "", "", "/search?%5Bredacted%5D=#section", ""},
		{"form-percent", "/search", "q=%zz", "application/x-www-form-urlencoded", "/search", "%5Bredacted+unparseable+body%5D="},
		{"form-semicolon", "/search", "q=a;b", "application/x-www-form-urlencoded", "/search", "%5Bredacted+unparseable+body%5D="},
		{"good-query", "/search?q=hello+world&token=private", "", "", "/control", ""},
		{"good-form", "/search", "q=hello+world&password=private", "application/x-www-form-urlencoded", "/control", ""},
		{"bad-json", "/search", "{broken", "application/json", "/control", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			c := NewCenter(Options{FeedbackDir: dir})
			t.Cleanup(c.Close)
			req := testCtx()
			req.URI, req.RawPath = tc.uri, tc.uri
			req.Headers = map[string]string{"Content-Type": tc.kind, "Authorization": "private"}
			req.RawBody = []byte(tc.body)
			if _, err := c.AddSample(req, "benign", "", "synthetic", "train"); err != nil {
				t.Fatal(err)
			}
			req.TraceID, req.URI, req.RawPath, req.RawBody = "control", tc.otherURI, tc.otherURI, []byte(tc.otherBody)
			if _, err := c.AddSample(req, "malicious", "SQLI", "synthetic-control", "test"); err != nil {
				t.Fatal(err)
			}
			want, err := c.ExportFeedback("stable", "synthetic redaction regression", "test-only", true)
			if err != nil {
				t.Fatal(err)
			}
			wantSamples := c.Samples()
			original := map[string][]byte{}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				path := filepath.Join(dir, e.Name())
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				original[path] = raw
			}
			c.Close()
			for i := 0; i < 4; i++ {
				restored := NewCenter(Options{FeedbackDir: dir})
				got, err := restored.ExportFeedback("stable", "synthetic redaction regression", "test-only", true)
				samples, status := restored.Samples(), restored.FeedbackStatus()
				restored.Close()
				if err != nil || status["healthy"] != true {
					t.Fatalf("restart %d: %v / %v", i, err, status)
				}
				a, _ := json.Marshal(want)
				b, _ := json.Marshal(got)
				beforeSamples := sampleJSON(wantSamples)
				afterSamples := sampleJSON(samples)
				if !bytes.Equal(a, b) || !bytes.Equal(beforeSamples, afterSamples) {
					t.Fatalf("restart %d changed retained context, fingerprint or dataset", i)
				}
				for path, raw := range original {
					current, err := os.ReadFile(path)
					if err != nil || !bytes.Equal(raw, current) {
						t.Fatalf("recovery rewrote archive: %s / %v", path, err)
					}
				}
			}
		})
	}
}
