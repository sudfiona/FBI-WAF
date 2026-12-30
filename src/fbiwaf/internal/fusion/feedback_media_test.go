package fusion

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFeedbackMediaTypeStableRecovery(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
		headers          map[string]string
	}{
		{"json", `{"password":"private-canary","q":"hello"}`, `{"password":"[redacted]","q":"hello"}`, map[string]string{"Content-Type": "Application/JSON; charset=utf-8"}},
		{"form", "password=private-canary&q=hello", "password=%5Bredacted%5D&q=hello", map[string]string{"content-type": "application/x-www-form-urlencoded; charset=utf-8"}},
		{"json-parameter-form", `{"password":"private-canary","q":"hello"}`, `{"password":"[redacted]","q":"hello"}`, map[string]string{"Content-Type": `application/json; note="application/x-www-form-urlencoded"`}},
		{"form-parameter-json", "password=private-canary&q=hello", "password=%5Bredacted%5D&q=hello", map[string]string{"Content-Type": `application/x-www-form-urlencoded; note="application/json"`}},
		{"same-base", `{"password":"private-canary","q":"hello"}`, `{"password":"[redacted]","q":"hello"}`, map[string]string{"Content-Type": "application/json; charset=utf-8", "content-type": "Application/JSON; charset=us-ascii"}},
		{"conflicting", `{"password":"private-canary","q":"hello"}`, "", map[string]string{"Content-Type": "application/json", "content-type": "application/x-www-form-urlencoded"}},
		{"unknown-conflict", `{"password":"private-canary","q":"hello"}`, "", map[string]string{"Content-Type": "application/json", "CONTENT-TYPE": "text/plain"}},
		{"invalid-conflict", `{"password":"private-canary","q":"hello"}`, "", map[string]string{"Content-Type": "application/json", "Content-type": ""}},
		{"invalid-parameter", `{"password":"private-canary","q":"hello"}`, "", map[string]string{"Content-Type": "application/json; =broken"}},
		{"substring-unknown", `{"password":"private-canary","q":"hello"}`, "", map[string]string{"Content-Type": "text/application/json"}},
		{"unknown-parameter", `{"password":"private-canary","q":"hello"}`, "", map[string]string{"Content-Type": `text/plain; note="application/json"`}},
		{"missing", `{"password":"private-canary","q":"hello"}`, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := testCtx()
			req.URI, req.RawPath, req.RawBody, req.Headers = "/media?q=query", "/media?q=query", []byte(tc.body), tc.headers
			// Repeated independent sanitization catches map-iteration selection.
			for i := 0; i < 64; i++ {
				got := sanitizeSample(req)
				if string(got.RawBody) != tc.want || strings.Contains(feedbackInput(got), "private-canary") {
					t.Fatalf("pass %d: got %q, want %q", i, got.RawBody, tc.want)
				}
			}
			dir := t.TempDir()
			c := NewCenter(Options{FeedbackDir: dir})
			t.Cleanup(c.Close)
			first, err := c.AddSample(req, "benign", "", "synthetic", "train")
			if err != nil {
				t.Fatal(err)
			}
			req.TraceID, req.URI, req.RawPath, req.RawBody, req.Headers = "heldout", "/heldout", "/heldout", nil, nil
			if _, err := c.AddSample(req, "malicious", "SQLI", "synthetic", "test"); err != nil {
				t.Fatal(err)
			}
			before, err := c.ExportFeedback("media", "synthetic media regression", "test-only", true)
			if err != nil {
				t.Fatal(err)
			}
			wantDataset, _ := json.Marshal(before)
			wantSample, _ := json.Marshal(first)
			archive := map[string][]byte{}
			files, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, file := range files {
				path := filepath.Join(dir, file.Name())
				raw, err := os.ReadFile(path)
				if err != nil || bytes.Contains(raw, []byte("private-canary")) {
					t.Fatal("archive read or privacy failure", err)
				}
				archive[path] = raw
			}
			c.Close()
			for i := 0; i < 4; i++ {
				recovered := NewCenter(Options{FeedbackDir: dir})
				dataset, err := recovered.ExportFeedback("media", "synthetic media regression", "test-only", true)
				samples, status := recovered.Samples(), recovered.FeedbackStatus()
				recovered.Close()
				if err != nil || status["healthy"] != true {
					t.Fatalf("restart %d: %v / %v", i, err, status)
				}
				gotDataset, _ := json.Marshal(dataset)
				if !bytes.Equal(wantDataset, gotDataset) {
					t.Fatalf("restart %d changed dataset", i)
				}
				found := false
				for _, sample := range samples {
					if sample.ID == first.ID {
						found = true
						raw, _ := json.Marshal(sample)
						if !bytes.Equal(raw, wantSample) {
							t.Fatalf("restart %d changed sample", i)
						}
					}
				}
				if !found {
					t.Fatal("sample missing")
				}
				for path, want := range archive {
					if raw, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, want) {
						t.Fatalf("archive changed: %v", err)
					}
				}
			}
		})
	}
}
