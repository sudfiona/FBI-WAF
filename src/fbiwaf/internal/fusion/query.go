package fusion

import (
	"encoding/json"
	"net/url"
	"strings"
)

// AlertByID returns a detached copy of one retained alert. It is intended for
// management-plane read paths; callers cannot mutate the centre's live state.
func (c *Center) AlertByID(id string) (Alert, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, a := range c.alerts {
		if a.ID != id {
			continue
		}
		a.FinalVerdict = cloneFinal(a.FinalVerdict)
		return a, true
	}
	return Alert{}, false
}

// RequestByAlert returns the retained request capture associated with an alert.
// The capture is sanitized on every read, so credentials and sensitive fields
// are never exposed through a management API even if an older record predates
// the current sanitization policy. A missing capture is a normal outcome for
// asynchronous RASP/HIPS alerts.
func (c *Center) RequestByAlert(id string) (HTTPContext, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, a := range c.alerts {
		if a.ID != id {
			continue
		}
		if a.captureTraceID == "" {
			return HTTPContext{}, false
		}
		req, ok := c.requests[banKey(a.SiteID, a.captureTraceID)]
		if !ok || req.SiteID != a.SiteID || req.TenantID != a.TenantID {
			return HTTPContext{}, false
		}
		out := sanitizeSample(req)
		// The retained capture may have been recorded before redaction was
		// introduced. Drop every credential-shaped header, not just the common
		// fixed set used by the training sample path.
		for key := range out.Headers {
			if sensitiveField(key) {
				delete(out.Headers, key)
			}
		}
		contentType := ""
		for key, value := range out.Headers {
			if strings.EqualFold(key, "Content-Type") {
				contentType = strings.ToLower(value)
				break
			}
		}
		// Only expose bodies with a structured sanitizer. Plain text, multipart,
		// malformed JSON/forms, and unknown types could contain arbitrary secrets.
		if strings.Contains(contentType, "application/json") {
			var valid any
			if len(out.RawBody) == 0 || json.Unmarshal(out.RawBody, &valid) != nil {
				out.RawBody = nil
			}
		} else if strings.Contains(contentType, "application/x-www-form-urlencoded") {
			if _, err := url.ParseQuery(string(req.RawBody)); err != nil {
				out.RawBody = nil
			}
		} else {
			out.RawBody = nil
		}
		return out, true
	}
	return HTTPContext{}, false
}
