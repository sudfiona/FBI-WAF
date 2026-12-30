package fusion

import (
	"fbiwaf/internal/ml"
	"strings"
	"testing"
)

func TestFeedbackInputRetainsPrivateCanonicalViewAcrossRecovery(t *testing.T) {
	dir := t.TempDir()
	c := NewCenter(Options{FeedbackDir: dir})
	t.Cleanup(c.Close)
	req := testCtx()
	req.URI = "/search?q=second&q=first&token=private-query"
	req.Headers = map[string]string{"Content-Type": "application/json", "Authorization": "private-auth"}
	req.RawBody = []byte(`{"message":"中文","password":"private-body"}`)
	req.DecodedParams = map[string]string{"q": "first", "message": "中文", "password": "private-body"}
	if _, err := c.AddSample(req, "benign", "", "synthetic", "train"); err != nil {
		t.Fatal(err)
	}
	req.TraceID, req.URI, req.Headers, req.RawBody, req.DecodedParams = "regression", "/different", nil, nil, nil
	if _, err := c.AddSample(req, "malicious", "test", "synthetic", "test"); err != nil {
		t.Fatal(err)
	}
	check := func(center *Center) string {
		t.Helper()
		d, err := center.ExportFeedback("canonical", "synthetic private-view test", "test-only", true)
		if err != nil {
			t.Fatal(err)
		}
		if len(d.Samples) != 2 {
			t.Fatal("sample count changed", len(d.Samples))
		}
		for i, sample := range center.Samples() {
			want := ml.RequestInput(sample.Context.URI, sample.Context.DecodedParams, sample.Context.RawBody)
			if d.Samples[i].Input != want {
				t.Fatalf("export differs from runtime serializer of retained view: %q / %q", d.Samples[i].Input, want)
			}
			if strings.Contains(want, "private-") {
				t.Fatal("canonical export retained a credential")
			}
		}
		if !strings.HasSuffix(d.Samples[0].Input, "\nsecond, first") {
			t.Fatalf("retained repeated-value order changed: %q", d.Samples[0].Input)
		}
		return d.Samples[0].Input
	}
	before := check(c)
	c.Close()
	recovered := NewCenter(Options{FeedbackDir: dir})
	defer recovered.Close()
	if after := check(recovered); after != before {
		t.Fatalf("archive recovery changed model input: %q / %q", before, after)
	}
}
