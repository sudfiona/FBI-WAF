package fusion

import (
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

func fingerprintContext(req HTTPContext) string {
	req.TraceID = ""    // recurring copies of exactly the approved sample may pass
	req.ClientPort = "" // a TCP reconnect must not invalidate a reviewed request
	req.Session.RequestCountWindow = 0
	req.Session.LastSeenTS = 0
	b, _ := json.Marshal(req)
	return digest(b)
}

// sanitizeSample strips credential-bearing headers/cookies and caps the body.
// Fingerprints are computed before sanitization and stored separately so that
// exact replays still match without retaining authorization material.
func sanitizeSample(req HTTPContext) HTTPContext {
	req = cloneContext(req)
	// Gateway Args contains cookie values too. Remove those mirrored parameters
	// before discarding header/cookie metadata, including arbitrary cookie names.
	for name := range req.Cookies {
		delete(req.DecodedParams, name)
	}
	for k := range req.Headers {
		if strings.EqualFold(k, "referer") || strings.EqualFold(k, "referrer") || strings.EqualFold(k, "location") {
			delete(req.Headers, k)
			continue
		}
		if strings.EqualFold(k, "cookie") {
			r := &http.Request{Header: http.Header{"Cookie": []string{req.Headers[k]}}}
			for _, cookie := range r.Cookies() {
				delete(req.DecodedParams, cookie.Name)
			}
		}
		if sensitiveField(k) || strings.EqualFold(k, "cookie") || strings.EqualFold(k, "set-cookie") {
			delete(req.Headers, k)
		}
	}
	req.Cookies = nil
	for k := range req.DecodedParams {
		if sensitiveField(k) || strings.HasPrefix(k, "__") {
			delete(req.DecodedParams, k)
		}
	}
	req.URI = redactURIQuery(req.URI)
	req.RawPath = redactURIQuery(req.RawPath)
	req.Session = SessionContext{}
	for k := range req.Headers {
		if sensitiveField(k) {
			delete(req.Headers, k)
		}
	}
	contentType := feedbackMediaType(req.Headers)
	if contentType == "application/json" {
		req.RawBody = redactJSON(req.RawBody)
	}
	if contentType == "application/x-www-form-urlencoded" {
		req.RawBody = redactForm(req.RawBody)
	}
	if contentType != "application/json" && contentType != "application/x-www-form-urlencoded" {
		// Unknown formats can contain unstructured secrets or uploaded files.
		req.RawBody = nil
	}
	// Flattened gateway parameters lose provenance (cookie, nested JSON parent,
	// opaque body). Rebuild the retained view only from already-redacted inputs.
	req.DecodedParams = map[string]string{}
	if u, err := url.Parse(req.URI); err == nil {
		for k, values := range u.Query() {
			if !sensitiveField(k) {
				req.DecodedParams[k] = strings.Join(values, ", ")
			}
		}
	}
	if contentType == "application/x-www-form-urlencoded" {
		if values, err := url.ParseQuery(string(req.RawBody)); err == nil {
			for k, values := range values {
				if !sensitiveField(k) {
					req.DecodedParams[k] = strings.Join(values, ", ")
				}
			}
		}
	}
	if contentType == "application/json" {
		var value any
		if json.Unmarshal(req.RawBody, &value) == nil {
			retainJSONParams(req.DecodedParams, "", value, 0)
		}
	}
	if len(req.RawBody) > 65536 {
		req.RawBody = append([]byte(nil), req.RawBody[:65536]...)
		req.BodyTruncated = true
	}
	return req
}

// A context map can contain differently cased copies of Content-Type. Select
// only an unambiguous, valid base media type, independent of map iteration.
// Parameters never select a second body parser. Invalid/conflicting declarations
// use the existing unknown-format policy, which discards opaque body data.
func feedbackMediaType(headers map[string]string) string {
	selected := ""
	for k, v := range headers {
		if !strings.EqualFold(k, "Content-Type") {
			continue
		}
		mediaType, _, err := mime.ParseMediaType(v)
		if err != nil || (selected != "" && selected != mediaType) {
			return ""
		}
		selected = mediaType
	}
	return selected
}

func retainJSONParams(out map[string]string, path string, value any, depth int) {
	if depth > 16 || len(out) >= 512 {
		return
	}
	switch v := value.(type) {
	case map[string]any:
		// Budget selection and flattened-path collisions must not depend on
		// Go's map iteration order: recovery sanitizes the archived JSON again.
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if len(out) >= 512 {
				break
			}
			if sensitiveField(k) {
				continue
			}
			name := k
			if path != "" {
				name = path + "." + k
			}
			retainJSONParams(out, name, v[k], depth+1)
		}
	case []any:
		for i, child := range v {
			if len(out) >= 512 {
				break
			}
			retainJSONParams(out, fmt.Sprintf("%s[%d]", path, i), child, depth+1)
		}
	case nil:
	default:
		if path != "" {
			out[path] = fmt.Sprint(v)
		}
	}
}

func sensitiveField(key string) bool {
	k := strings.ToLower(strings.NewReplacer("-", "_", " ", "_").Replace(key))
	for _, needle := range []string{"password", "passwd", "secret", "token", "api_key", "apikey", "authorization", "credential", "access_key", "private_key", "session"} {
		if strings.Contains(k, needle) {
			return true
		}
	}
	return false
}

func redactURIQuery(uri string) string {
	i := strings.IndexByte(uri, '?')
	if i < 0 {
		return uri
	}
	query := uri[i+1:]
	fragment := ""
	if j := strings.IndexByte(query, '#'); j >= 0 {
		fragment = query[j:]
		query = query[:j]
	}
	// Recovery sanitizes archived contexts again. Keep the exact legacy error
	// marker opaque instead of reinterpreting it as a valid bare query key.
	// Encoded keys and marker prefixes still go through normal redaction.
	if query == "[redacted]" {
		return uri
	}
	values, err := url.ParseQuery(query)
	if err != nil {
		return uri[:i+1] + "[redacted]" + fragment
	}
	for k := range values {
		if sensitiveField(k) {
			for n := range values[k] {
				values[k][n] = "[redacted]"
			}
		}
	}
	return uri[:i+1] + values.Encode() + fragment
}

func redactJSON(body []byte) []byte {
	var value any
	if json.Unmarshal(body, &value) != nil {
		return []byte("[redacted unparseable body]")
	}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				if sensitiveField(k) {
					x[k] = "[redacted]"
				} else {
					walk(val)
				}
			}
		case []any:
			for _, val := range x {
				walk(val)
			}
		}
	}
	walk(value)
	out, err := json.Marshal(value)
	if err != nil {
		return []byte("[redacted unparseable body]")
	}
	return out
}

func redactForm(body []byte) []byte {
	// Preserve the archived parse-failure marker across repeated sanitization.
	// Only this complete byte string is opaque; ordinary form keys remain data.
	if string(body) == "[redacted unparseable body]" {
		return body
	}
	values, err := url.ParseQuery(string(body))
	if err != nil {
		return []byte("[redacted unparseable body]")
	}
	for k := range values {
		if sensitiveField(k) {
			for i := range values[k] {
				values[k][i] = "[redacted]"
			}
		}
	}
	return []byte(values.Encode())
}

// MarkFalsePositive stores an analyst-labelled sample; it never trains a
// model. The ephemeral allow rule matches the complete request fingerprint.
func (c *Center) MarkFalsePositive(alertID string) (Sample, error) {
	c.feedbackMu.Lock()
	defer c.feedbackMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.markFalsePositiveLocked(alertID, "console", "")
}

func (c *Center) markFalsePositiveLocked(alertID, operator, remark string) (Sample, error) {
	for key, a := range c.alerts {
		if a.ID == alertID {
			if a.captureTraceID == "" {
				return Sample{}, fmt.Errorf("request sample unavailable")
			}
			req, ok := c.requests[banKey(a.SiteID, a.captureTraceID)]
			if !ok || req.SiteID != a.SiteID || req.TenantID != a.TenantID {
				return Sample{}, fmt.Errorf("request sample unavailable")
			}
			if req.BodyTruncated {
				return Sample{}, fmt.Errorf("complete request body required for exact feedback allow")
			}
			fp := c.requestFingerprints[banKey(a.SiteID, a.captureTraceID)]
			if a.FalsePositive {
				for _, prior := range c.samples {
					if prior.AlertID == alertID && prior.Context.SiteID == a.SiteID && prior.Context.TenantID == a.TenantID && prior.Fingerprint == fp {
						prior.Context = cloneContext(prior.Context)
						return prior, nil
					}
				}
			}
			until := c.opts.Now().Add(c.opts.FeedbackTTL)
			s, err := c.addFeedbackLocked(req, "benign", "", "analyst", "train", alertID, operator, remark, fp, until)
			if err != nil {
				return Sample{}, err
			}
			if len(c.allows) >= c.opts.RequestCapacity {
				c.pruneLocked(c.opts.Now())
				if len(c.allows) >= c.opts.RequestCapacity {
					for k := range c.allows {
						delete(c.allows, k)
						break
					}
				}
			}
			c.allows[fp] = until
			// Disk IO releases c.mu; preserve newer evidence/count changes and
			// never resurrect an alert evicted while the archive was written.
			if current, ok := c.alerts[key]; ok && current.ID == a.ID {
				current.FalsePositive = true
				c.alerts[key] = current
			}
			return s, nil
		}
	}
	return Sample{}, fmt.Errorf("alert not found")
}

func (c *Center) AddSample(req HTTPContext, label, attackType, origin, split string) (Sample, error) {
	if label != "benign" && label != "malicious" && label != "uncertain" {
		return Sample{}, fmt.Errorf("invalid sample label")
	}
	if label == "malicious" && attackType == "" {
		return Sample{}, fmt.Errorf("malicious sample requires attack_type")
	}
	if split != "train" && split != "test" && split != "review" {
		return Sample{}, fmt.Errorf("invalid sample split")
	}
	if label == "uncertain" && split != "review" {
		return Sample{}, fmt.Errorf("uncertain sample must stay in review")
	}
	if req.BodyTruncated {
		return Sample{}, fmt.Errorf("complete request body required for feedback sample")
	}
	c.feedbackMu.Lock()
	defer c.feedbackMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.addFeedbackLocked(req, label, attackType, origin, split, "", origin, "", "", time.Time{})
}

func (c *Center) Samples() []Sample {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := append([]Sample(nil), c.samples...)
	for i := range out {
		out[i].Context = cloneContext(out[i].Context)
		out[i].Fingerprint = ""
	}
	return out
}

// MarkAlert records analyst handling state. False-positive marking uses the
// same real feedback path as MarkFalsePositive.
func (c *Center) MarkAlert(id, status, note string) error {
	if status != "open" && status != "handled" && status != "resolved" && status != "false_positive" {
		return fmt.Errorf("invalid alert status")
	}
	c.feedbackMu.Lock()
	defer c.feedbackMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if status == "false_positive" {
		if _, err := c.markFalsePositiveLocked(id, "console", note); err != nil {
			return err
		}
	}
	for k, a := range c.alerts {
		if a.ID == id {
			a.Status = status
			a.Note = note
			c.alerts[k] = a
			return nil
		}
	}
	return fmt.Errorf("alert not found")
}
