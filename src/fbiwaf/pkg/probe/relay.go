package probe

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
)

// RuntimeRelay accepts events only through a separately protected loopback
// listener. Token is a random deployment secret (at least 32 bytes). Never
// expose this handler on a public management listener.
func (c *Client) RuntimeRelay(token string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(token) < 32 || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/event" || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		defer r.Body.Close()
		r.Body = http.MaxBytesReader(w, r.Body, int64(c.cfg.MaxEventBytes))
		var e Event
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if dec.Decode(&e) != nil || dec.Decode(new(any)) != io.EOF {
			http.Error(w, "invalid event", 400)
			return
		}
		if e.EventID == "" {
			e.EventID = newTrace("evt-")
		}
		if e.TraceID == "" {
			e.TraceID = newTrace("runtime-")
		}
		// A local runtime cannot prove request attribution. Only explicit Go
		// gateway integration may opt into automatic bans or operation blocking.
		e.ClientIP = ""
		e.IsMirrorTraffic = true
		e.ActionBlocked = false
		e.ProbeID = c.cfg.ProbeID
		e.SiteID = c.cfg.SiteID
		if e.Runtime == "" {
			e.Runtime = c.cfg.Runtime
		}
		b, err := json.Marshal(e)
		if err != nil {
			http.Error(w, "invalid event", 400)
			return
		}
		if !c.spool.has(e.EventID, b) {
			err = c.Report(e)
		}
		if err != nil {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "not accepted", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accepted":true,"event_id":` + strconv.Quote(e.EventID) + `}`))
	})
}
