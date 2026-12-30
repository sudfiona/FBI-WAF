package fusion

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// More than 512 eligible leaves exercises the retention boundary rather than
// only the serializer's final key sort. All payloads here are synthetic.
func TestFeedbackJSONRetentionDeterministicAcrossRecovery(t *testing.T) {
	dir := t.TempDir()
	fields := make(map[string]string)
	for i := 0; i < 513; i++ {
		fields[fmt.Sprintf("k%03d", i)] = fmt.Sprintf("value-%03d", i)
	}
	fields["password"] = "must-not-survive"
	body, err := json.Marshal(map[string]any{"payload": fields})
	if err != nil {
		t.Fatal(err)
	}
	req := testCtx()
	req.URI = "/synthetic-json"
	req.Headers = map[string]string{"Content-Type": "application/json"}
	req.RawBody = body
	c := NewCenter(Options{FeedbackDir: dir})
	t.Cleanup(c.Close)
	if _, err := c.AddSample(req, "benign", "", "synthetic", "train"); err != nil {
		t.Fatal(err)
	}
	control := testCtx()
	control.URI = "/synthetic-control?kind=malicious"
	if _, err := c.AddSample(control, "malicious", "synthetic", "synthetic", "test"); err != nil {
		t.Fatal(err)
	}
	read := func(center *Center) string {
		t.Helper()
		d, err := center.ExportFeedback("deterministic", "synthetic retention boundary", "test-only", true)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range d.Samples {
			if s.Label == "benign" {
				return s.Input
			}
		}
		t.Fatal("missing benign sample")
		return ""
	}
	want := read(c)
	c.Close()
	for i := 0; i < 24; i++ {
		recovered := NewCenter(Options{FeedbackDir: dir})
		got := read(recovered)
		recovered.Close()
		if got != want {
			t.Fatalf("recovery %d changed retained model input", i)
		}
	}
}

func TestRetainJSONParamsStableBudgetOrder(t *testing.T) {
	value := map[string]any{
		"z": "last", "password": "hidden",
		"a": []any{map[string]any{"z": "array-last", "a": "array-first"}, "second"},
	}
	for i := 0; i < 64; i++ {
		out := make(map[string]string)
		for j := 0; j < 510; j++ {
			out[fmt.Sprint(j)] = "existing-query-value"
		}
		retainJSONParams(out, "", value, 0)
		got := map[string]string{}
		for _, key := range []string{"a[0].a", "a[0].z", "a[1]", "z", "password"} {
			if v, ok := out[key]; ok {
				got[key] = v
			}
		}
		want := map[string]string{"a[0].a": "array-first", "a[0].z": "array-last"}
		if len(out) != 512 || !reflect.DeepEqual(got, want) {
			t.Fatalf("iteration %d: unstable budget selection: %v (%d entries)", i, got, len(out))
		}
	}
}

func TestRetainJSONParamsStableFlattenedCollisions(t *testing.T) {
	for _, body := range []string{
		`{"a.b":"flat","a":{"b":"nested"}}`,
		`{"a[0]":"flat","a":["array"]}`,
	} {
		t.Run(body, func(t *testing.T) {
			var value any
			if err := json.Unmarshal([]byte(body), &value); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 64; i++ {
				out := map[string]string{}
				retainJSONParams(out, "", value, 0)
				if len(out) != 1 {
					t.Fatal(out)
				}
				for _, got := range out {
					if got != "flat" {
						t.Fatalf("iteration %d: collision selection changed: %v", i, out)
					}
				}
			}
		})
	}
}

func TestRetainJSONParamsQueryPrecedenceAndFullBudget(t *testing.T) {
	for _, count := range []int{0, 510, 511, 512, 513} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			out := map[string]string{"a.b": "query"}
			for i := 0; i < count; i++ {
				out[fmt.Sprint(i)] = "query"
			}
			value := map[string]any{
				"a":        map[string]any{"b": "nested"},
				"password": map[string]any{"child": "must-not-survive"},
				"z":        "last",
			}
			retainJSONParams(out, "", value, 0)
			want := "nested"
			if count >= 511 {
				want = "query"
			}
			if out["a.b"] != want {
				t.Fatalf("query precedence at %d: %q, want %q", count, out["a.b"], want)
			}
			_, hasLast := out["z"]
			if hasLast != (count < 511) {
				t.Fatalf("last leaf at %d: %v", count, hasLast)
			}
			if _, leaked := out["password.child"]; leaked {
				t.Fatal("sensitive branch retained")
			}
		})
	}
}

func TestFeedbackJSONRetentionKeepsRedactedBodyAndDepthBoundary(t *testing.T) {
	req := testCtx()
	req.URI = "/synthetic?token=private-query&a.b=query"
	req.Headers = map[string]string{"Content-Type": "application/json", "Cookie": "id=private-cookie", "Authorization": "private-auth"}
	req.DecodedParams = map[string]string{"cookie-copy": "private-cookie"}
	req.RawBody = []byte(`{"a.b":"flat","a":{"b":"nested","password":{"child":"private-body"}}}`)
	for i := 0; i < 64; i++ {
		got := sanitizeSample(req)
		input := feedbackInput(got)
		if got.DecodedParams["a.b"] != "flat" || strings.Contains(input, "private-") {
			t.Fatalf("retention or redaction changed: %q", input)
		}
		var body map[string]json.RawMessage
		if err := json.Unmarshal(got.RawBody, &body); err != nil || len(body["a"]) == 0 || len(body["a.b"]) == 0 {
			t.Fatal("flattened collision removed original redacted JSON fields", err)
		}
	}
	value := map[string]any{"leaf": "value"}
	atLimit, beyondLimit := map[string]string{}, map[string]string{}
	retainJSONParams(atLimit, "p", value, 15)
	retainJSONParams(beyondLimit, "p", value, 16)
	if atLimit["p.leaf"] != "value" || len(beyondLimit) != 0 {
		t.Fatalf("depth boundary changed: %v / %v", atLimit, beyondLimit)
	}
}
