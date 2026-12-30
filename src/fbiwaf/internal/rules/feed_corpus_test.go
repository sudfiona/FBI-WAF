package rules_test

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fbiwaf/internal/rules"
	"fbiwaf/internal/ruleset"
	"fbiwaf/internal/tx"
)

// This exercises the repository's small synthetic corpus, not an OWASP/CVE
// coverage benchmark. Changes to fixture payloads or expected rules run through
// the same request population and phase evaluation used by the real engine.
func TestFeedCorpusRegression(t *testing.T) {
	files := ruleset.Load()
	if len(files) == 0 {
		t.Fatal("embedded rules are empty")
	}
	packages, err := filepath.Glob(filepath.Join("..", "ruleset", "feeds", "packages", "*.conf"))
	if err != nil || len(packages) == 0 {
		t.Fatalf("feed rule packages: %v, count=%d", err, len(packages))
	}
	for _, path := range packages {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Base(path)
		if _, exists := files[name]; exists {
			t.Fatalf("feed rule filename collides with embedded rules: %s", name)
		}
		files[name] = string(body)
	}
	engine := rules.New(rules.Options{Paranoia: 2, InboundThreshold: 5, OutboundThreshold: 4, Semantic: true, SemanticMinScore: 4})
	engine.Load(files)
	if errors := engine.Stats().Errors; len(errors) != 0 {
		t.Fatalf("rules failed to load: %v", errors)
	}
	for _, family := range []string{"attack", "cve", "upload-deser", "outbound"} {
		t.Run(family, func(t *testing.T) {
			path := filepath.Join("..", "ruleset", "feeds", "samples", family, "cases.jsonl")
			file, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			scanner := bufio.NewScanner(file)
			scanner.Buffer(make([]byte, 4096), 1<<20)
			names := map[string]bool{}
			count, positive, negative, line := 0, 0, 0, 0
			for scanner.Scan() {
				line++
				raw := bytes.TrimSpace(scanner.Bytes())
				if len(raw) == 0 || raw[0] == '#' {
					continue
				}
				c, err := decodeFeedCase(raw)
				if err != nil {
					t.Fatalf("%s:%d: %v", path, line, err)
				}
				if names[c.Name] {
					t.Fatalf("duplicate case name %q at line %d", c.Name, line)
				}
				names[c.Name] = true
				count++
				if c.Expect == "deny" {
					positive++
				} else {
					negative++
				}
				t.Run(c.Name, func(t *testing.T) { evaluateFeedCase(t, engine, c) })
			}
			if err := scanner.Err(); err != nil {
				t.Fatal(err)
			}
			if count == 0 || positive == 0 || negative == 0 {
				t.Fatalf("corpus needs both positive and negative cases: total=%d positive=%d negative=%d", count, positive, negative)
			}
			t.Logf("synthetic fixtures: %d (%d deny, %d pass)", count, positive, negative)
		})
	}
}

type feedCase struct {
	Name       string            `json:"name"`
	Desc       string            `json:"desc"`
	Method     string            `json:"method"`
	Path       string            `json:"path"`
	Headers    map[string]string `json:"headers"`
	Body       *string           `json:"body"`
	BodyHex    *string           `json:"body_hex"`
	Ctype      string            `json:"ctype"`
	Multipart  *feedMultipart    `json:"multipart"`
	Resp       *feedResponse     `json:"resp"`
	Expect     string            `json:"expect"`
	ExpectRule string            `json:"expect_rule"`
}

type feedMultipart struct {
	Field    string `json:"field"`
	Filename string `json:"filename"`
	Ctype    string `json:"ctype"`
	Content  string `json:"content"`
}

type feedResponse struct {
	Status  int               `json:"status"`
	Ctype   string            `json:"ctype"`
	Body    string            `json:"body"`
	Headers map[string]string `json:"headers"`
}

func decodeFeedCase(raw []byte) (feedCase, error) {
	var c feedCase
	if err := uniqueFeedJSON(json.NewDecoder(bytes.NewReader(raw)), 0); err != nil {
		return c, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return c, fmt.Errorf("trailing JSON data")
	}
	if strings.TrimSpace(c.Name) == "" || strings.TrimSpace(c.Method) == "" || strings.TrimSpace(c.Path) == "" || (c.Expect != "deny" && c.Expect != "pass") {
		return c, fmt.Errorf("name/method/path and expect=deny|pass required")
	}
	if (c.Body != nil && c.BodyHex != nil) || (c.Multipart != nil && (c.Body != nil || c.BodyHex != nil)) {
		return c, fmt.Errorf("request body representations are mutually exclusive")
	}
	if c.BodyHex != nil {
		if _, err := hex.DecodeString(*c.BodyHex); err != nil {
			return c, fmt.Errorf("body_hex: %w", err)
		}
	}
	return c, nil
}

func TestFeedCaseRejectsMalformedInput(t *testing.T) {
	for _, raw := range []string{
		`{"name":"x","method":"GET","path":"/","expect":"maybe"}`,
		`{"method":"GET","path":"/","expect":"pass"}`,
		`{"name":"x","method":"GET","path":"/","expect":"pass","unknown":1}`,
		`{"name":"x","method":"GET","path":"/","expect":"pass","body_hex":"0g"}`,
		`{"name":"x","method":"GET","path":"/","expect":"pass","body_hex":"abc"}`,
		`{"name":"x","method":"GET","path":"/","expect":"pass","body":"","body_hex":""}`,
		`{"name":"x","method":"GET","path":"/","expect":"pass","headers":{"X":"1","X":"2"}}`,
		`{"name":"x","name":"y","method":"GET","path":"/","expect":"pass"}`,
		`{"name":"x","method":"GET","path":"/","expect":"pass"} {}`,
	} {
		if _, err := decodeFeedCase([]byte(raw)); err == nil {
			t.Errorf("malformed fixture was accepted: %s", raw)
		}
	}
}

func uniqueFeedJSON(d *json.Decoder, depth int) error {
	if depth > 32 {
		return fmt.Errorf("fixture JSON exceeds depth limit")
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	delim, composite := token.(json.Delim)
	if !composite {
		return nil
	}
	seen := map[string]bool{}
	for d.More() {
		if delim == '{' {
			key, err := d.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok || seen[name] {
				return fmt.Errorf("invalid or duplicate fixture key")
			}
			seen[name] = true
		}
		if err := uniqueFeedJSON(d, depth+1); err != nil {
			return err
		}
	}
	_, err = d.Token()
	return err
}

func evaluateFeedCase(t *testing.T, engine *rules.Engine, c feedCase) {
	t.Helper()
	var body []byte
	ctype := c.Ctype
	if c.Body != nil {
		body = []byte(*c.Body)
	}
	if c.BodyHex != nil {
		var err error
		body, err = hex.DecodeString(*c.BodyHex)
		if err != nil {
			t.Fatal(err)
		}
	}
	if c.Multipart != nil {
		var buffer bytes.Buffer
		writer := multipart.NewWriter(&buffer)
		h := textproto.MIMEHeader{}
		h.Set("Content-Disposition", fmt.Sprintf(`form-data; name=%q; filename=%q`, c.Multipart.Field, c.Multipart.Filename))
		if c.Multipart.Ctype != "" {
			h.Set("Content-Type", c.Multipart.Ctype)
		}
		part, err := writer.CreatePart(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(part, c.Multipart.Content); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		ctype, body = writer.FormDataContentType(), buffer.Bytes()
	}
	request, err := http.NewRequest(c.Method, "http://fixture.test"+c.Path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if ctype != "" {
		request.Header.Set("Content-Type", ctype)
	}
	for name, value := range c.Headers {
		request.Header.Set(name, value)
	}
	transaction := tx.New()
	if err := transaction.Populate(request, "feed-corpus", "", nil, 4<<20); err != nil {
		t.Fatal(err)
	}
	engine.Evaluate(transaction, 1)
	engine.Evaluate(transaction, 2)
	engine.EvaluateSemantic(transaction)
	if c.Resp != nil {
		h := http.Header{"Content-Type": {c.Resp.Ctype}}
		for key, value := range c.Resp.Headers {
			h.Set(key, value)
		}
		transaction.Resp = &tx.Response{Status: c.Resp.Status, Header: h, ContentType: c.Resp.Ctype, Body: []byte(c.Resp.Body)}
		engine.Evaluate(transaction, 3)
		engine.Evaluate(transaction, 4)
		engine.EvaluateResponseSemantic(transaction)
	}
	blocked := transaction.Action == "deny" || transaction.Action == "drop"
	if blocked != (c.Expect == "deny") {
		t.Errorf("expect=%s action=%q score=%d", c.Expect, transaction.Action, transaction.Score)
	}
	if c.ExpectRule != "" {
		for _, finding := range transaction.Finds {
			if finding.RuleID == c.ExpectRule {
				return
			}
		}
		t.Errorf("expected rule %s was not hit", c.ExpectRule)
	}
}
