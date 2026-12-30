package admin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/tx"
)

func (s *Server) v1Probes(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET", "PUT") {
		return
	}
	center := s.fusionCenter()
	if center == nil {
		v1Error(w, 503, "fusion center unavailable")
		return
	}
	if r.Method == "PUT" {
		var in struct {
			ID   string `json:"id"`
			Mode string `json:"mode"`
		}
		if !v1Decode(w, r, &in) {
			return
		}
		if !validSiteID(in.ID) || (in.Mode != "alert" && in.Mode != "block" && in.Mode != "off") {
			v1Error(w, 400, "valid probe id and alert/block/off mode required")
			return
		}
		if in.Mode == "block" {
			online := false
			for _, p := range center.Probes() {
				if p.ID == in.ID && p.Online {
					online = true
				}
			}
			if !online {
				v1Error(w, 409, "offline or unknown probe cannot receive block policy")
				return
			}
		}
		if e := center.SetProbeMode(in.ID, in.Mode); e != nil {
			v1Error(w, 404, e.Error())
			return
		}
	}
	v1JSON(w, 200, "ok", map[string]any{"probes": center.Probes(), "storage": "memory_bounded", "heartbeat_ttl_sec": 90, "delivery": "heartbeat_poll"})
}

// v1Probe preserves the collection PUT for existing clients while offering the
// specification's resource URL. The path identity is authoritative.
func (s *Server) v1Probe(w http.ResponseWriter, r *http.Request, id string) {
	if !v1Method(w, r, "PUT") {
		return
	}
	if !validSiteID(id) {
		v1Error(w, 400, "invalid probe id")
		return
	}
	var in struct {
		Mode string `json:"mode"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	center := s.fusionCenter()
	if center == nil {
		v1Error(w, 503, "fusion center unavailable")
		return
	}
	if in.Mode != "alert" && in.Mode != "block" && in.Mode != "off" {
		v1Error(w, 400, "mode must be alert, block or off")
		return
	}
	if in.Mode == "block" {
		_, online := center.ProbeMode(id)
		if !online {
			v1Error(w, 409, "offline or unknown probe cannot receive block policy")
			return
		}
	}
	if err := center.SetProbeMode(id, in.Mode); err != nil {
		v1Error(w, 404, err.Error())
		return
	}
	v1JSON(w, 200, "ok", map[string]any{"id": id, "mode": in.Mode, "delivery": "heartbeat_poll"})
}

// HIPS queries expose the retained aggregate alert evidence, not a fabricated
// raw event stream. POST on this URL remains mTLS-authenticated ingestion.
func (s *Server) v1HIPSEvents(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET") {
		return
	}
	center := s.fusionCenter()
	if center == nil {
		v1Error(w, 503, "fusion center unavailable")
		return
	}
	start, e := v1QueryInt(r, "start_time", 0)
	if e != nil {
		v1Error(w, 400, e.Error())
		return
	}
	end, e := v1QueryInt(r, "end_time", 0)
	if e != nil || end > 0 && end < start {
		v1Error(w, 400, "invalid end_time")
		return
	}
	limit, e := v1QueryInt(r, "limit", 100)
	if e != nil || limit < 1 || limit > 1000 {
		v1Error(w, 400, "limit must be 1-1000")
		return
	}
	q := r.URL.Query()
	rows := make([]fusion.Alert, 0)
	for _, a := range center.Alerts() {
		if q.Get("site_id") != "" && a.SiteID != q.Get("site_id") || q.Get("trace_id") != "" && a.TraceID != q.Get("trace_id") {
			continue
		}
		if start > 0 && a.UpdatedAt.Unix() < start || end > 0 && a.CreatedAt.Unix() > end {
			continue
		}
		evidences := make([]fusion.Evidence, 0)
		for _, ev := range a.Evidences {
			if ev.Source == fusion.ModuleHIPS {
				evidences = append(evidences, ev)
			}
		}
		if len(evidences) == 0 {
			continue
		}
		a.Evidences = evidences
		rows = append(rows, a)
		if int64(len(rows)) >= limit {
			break
		}
	}
	v1JSON(w, 200, "ok", map[string]any{"events": rows, "storage": "memory_bounded", "scope": "retained_hips_alert_aggregates", "limit": limit})
}

// Probe identities are derived exclusively from verified leaf certificate URI
// SANs. Reverse-proxy headers and certificate CommonName are never trusted.
func probeIdentity(r *http.Request) (site, probe string, ok bool) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return "", "", false
	}
	leaf := r.TLS.VerifiedChains[0][0]
	for _, uri := range leaf.URIs {
		if uri.Scheme != "spiffe" || uri.Host != "fbiwaf" || uri.User != nil || uri.RawQuery != "" || uri.Fragment != "" {
			continue
		}
		p := strings.Split(uri.Path, "/")
		if len(p) != 5 || p[0] != "" || p[1] != "site" || p[3] != "probe" || !validSiteID(p[2]) || !validSiteID(p[4]) {
			continue
		}
		expected := (&url.URL{Scheme: "spiffe", Host: "fbiwaf", Path: "/site/" + p[2] + "/probe/" + p[4]}).String()
		if uri.String() != expected {
			continue
		}
		if ok && (site != p[2] || probe != p[4]) {
			return "", "", false
		}
		site, probe, ok = p[2], p[4], true
	}
	return
}
func (s *Server) v1ProbeReport(w http.ResponseWriter, r *http.Request, path string) {
	if !v1Method(w, r, "POST") {
		return
	}
	if !v1AllowedIP(peerIP(r), s.rt.Config().Admin.ManagementAllowedCIDR) {
		v1Error(w, 403, "management address not allowed")
		return
	}
	siteID, probeID, ok := probeIdentity(r)
	if !ok {
		v1Error(w, 401, "verified mTLS SPIFFE probe identity required")
		return
	}
	cfg := s.rt.Config()
	i := siteIndex(cfg, siteID)
	if i < 0 {
		v1Error(w, 403, "certificate site is not configured")
		return
	}
	center := s.fusionCenter()
	if center == nil {
		v1Error(w, 503, "fusion center unavailable")
		return
	}
	if strings.HasSuffix(path, "/batch") {
		s.v1ProbeReportBatch(w, r, path, center, siteID, probeID, cfg)
		return
	}
	if path == "/rasp/heartbeat" {
		var in struct {
			ID       string `json:"id"`
			SiteID   string `json:"site_id"`
			Runtime  string `json:"runtime"`
			Version  string `json:"version"`
			Hostname string `json:"hostname"`
		}
		if !v1Decode(w, r, &in) {
			return
		}
		if in.ID != "" && in.ID != probeID || in.SiteID != "" && in.SiteID != siteID {
			v1Error(w, 403, "payload identity differs from certificate")
			return
		}
		if len(in.Runtime) == 0 || len(in.Runtime) > 32 || len(in.Version) > 128 || len(in.Hostname) > 253 {
			v1Error(w, 400, "invalid heartbeat fields")
			return
		}
		if e := center.Heartbeat(fusion.Probe{ID: probeID, SiteID: siteID, Runtime: in.Runtime, Version: in.Version, Hostname: in.Hostname}); e != nil {
			v1Error(w, 409, e.Error())
			return
		}
		for _, p := range center.Probes() {
			if p.ID == probeID {
				if v1AuditSite(cfg.Mode, cfg.Rules.AuditOnly, cfg.Sites[i].Mode, cfg.Sites[i].RunMode) {
					p.BlockEnabled = false
				}
				v1JSON(w, 200, "ok", p)
				return
			}
		}
		v1Error(w, 503, "probe registry unavailable")
		return
	}
	var body json.RawMessage
	if !v1Decode(w, r, &body) {
		return
	}
	var raw struct {
		ProbeID string          `json:"probe_id"`
		Event   json.RawMessage `json:"event"`
	}
	// Legacy clients send the event fields at the top level; optional nested
	// event remains accepted for batch-client interoperability.
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil {
		v1Error(w, 400, "invalid event JSON")
		return
	}
	if identity, present := fields["probe_id"]; present {
		if bytes.Equal(bytes.TrimSpace(identity), []byte("null")) || json.Unmarshal(identity, &raw.ProbeID) != nil {
			v1Error(w, 400, "probe_id must be a string")
			return
		}
	}
	if nested, ok := fields["event"]; ok {
		// The transport envelope has its own schema. Decoding the nested event
		// strictly does not validate extra fields alongside it.
		for field := range fields {
			if field != "event" && field != "probe_id" {
				v1Error(w, 400, "unknown event envelope field")
				return
			}
		}
		raw.Event = nested
	} else {
		// Remove the transport-only identity field before decoding the embedded
		// Event with DisallowUnknownFields.
		delete(fields, "probe_id")
		raw.Event, _ = json.Marshal(fields)
	}
	inEvent, err := decodeProbeEvent(raw.Event)
	if err != nil {
		v1Error(w, 400, "invalid event timestamp or app_pid")
		return
	}
	in := struct {
		ProbeID string
		fusion.Event
	}{ProbeID: raw.ProbeID, Event: inEvent}
	if in.ProbeID != "" && in.ProbeID != probeID || in.SiteID != "" && in.SiteID != siteID {
		v1Error(w, 403, "payload identity differs from certificate")
		return
	}
	if len(in.TraceID) == 0 || len(in.TraceID) > 128 || len(in.EventID) > 64 || len(in.Statement) > 65536 || len(in.StackTrace) > 65536 || len(in.Path) > 4096 || len(in.Runtime) > 32 || len(in.ProcessName) > 256 || len(in.HookType) > 128 || len(in.EventType) > 128 || in.RiskLevel < fusion.RiskInfo || in.RiskLevel > fusion.RiskCritical {
		v1Error(w, 400, "invalid event fields or risk_level")
		return
	}
	if in.ClientIP != "" {
		if _, e := netip.ParseAddr(in.ClientIP); e != nil {
			v1Error(w, 400, "client_ip must be an IP address")
			return
		}
	} else {
		in.IsMirrorTraffic = true
	}
	in.SiteID = siteID
	in.IsMirrorTraffic = v1AuditSite(cfg.Mode, cfg.Rules.AuditOnly, cfg.Sites[i].Mode, cfg.Sites[i].RunMode) || in.IsMirrorTraffic
	if path == "/rasp/events" {
		in.Source = fusion.ModuleRASP
		if in.HookType == "" {
			v1Error(w, 400, "hook_type required")
			return
		}
	} else {
		in.Source = fusion.ModuleHIPS
		if in.EventType == "" {
			v1Error(w, 400, "event_type required")
			return
		}
	}
	if !center.Policy(siteID).Enabled(in.Source) {
		v1Error(w, 409, "probe module disabled by policy")
		return
	}
	in.ProbeID = probeID
	in.Event.ProbeID = probeID
	if in.EventID == "" {
		in.EventID = "evt_" + tx.NewID()
	}
	if in.OccurredAt.IsZero() {
		in.OccurredAt = s.now()
	}
	out := center.ReportIngressEvent(in.Event)
	if !out.Accepted {
		v1Error(w, 503, "event was not accepted")
		return
	}
	v1JSON(w, 200, "accepted", map[string]any{"event_id": in.EventID, "accepted": true, "trace_id": in.TraceID, "probe_id": probeID, "processing": out.Reason})
}

func (s *Server) v1ProbeReportBatch(w http.ResponseWriter, r *http.Request, path string, center interface {
	ReportIngressEvent(fusion.Event) fusion.EventOutcome
	Policy(string) fusion.Policy
}, siteID, probeID string, cfg *config.Config) {
	if r.Method != http.MethodPost {
		v1Error(w, 405, "method not allowed")
		return
	}
	var in struct {
		Events []json.RawMessage `json:"events"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if len(in.Events) == 0 || len(in.Events) > 50 {
		v1Error(w, 400, "events must contain 1-50 items")
		return
	}
	source := fusion.ModuleRASP
	if strings.HasPrefix(path, "/hips/") {
		source = fusion.ModuleHIPS
	}
	if !center.Policy(siteID).Enabled(source) {
		v1Error(w, 409, "probe module disabled by policy")
		return
	}
	validated := make([]fusion.Event, 0, len(in.Events))
	for _, raw := range in.Events {
		ev, err := decodeProbeEvent(raw)
		if err != nil {
			v1Error(w, 400, "invalid event timestamp or app_pid")
			return
		}
		if ev.SiteID != "" && ev.SiteID != siteID {
			v1Error(w, 403, "payload identity differs from certificate")
			return
		}
		if ev.ProbeID != "" && ev.ProbeID != probeID {
			v1Error(w, 403, "payload identity differs from certificate")
			return
		}
		if len(ev.TraceID) == 0 || len(ev.TraceID) > 128 || len(ev.Statement) > 65536 || len(ev.StackTrace) > 65536 || len(ev.Path) > 4096 || ev.RiskLevel < fusion.RiskInfo || ev.RiskLevel > fusion.RiskCritical {
			v1Error(w, 400, "invalid event fields or risk_level")
			return
		}
		if source == fusion.ModuleRASP && ev.HookType == "" || source == fusion.ModuleHIPS && ev.EventType == "" {
			v1Error(w, 400, "event type required")
			return
		}
		if len(ev.EventID) > 64 || len(ev.Runtime) > 32 || len(ev.ProcessName) > 256 || len(ev.HookType) > 128 || len(ev.EventType) > 128 {
			v1Error(w, 400, "event metadata exceeds limits")
			return
		}
		if ev.ClientIP != "" {
			if _, err := netip.ParseAddr(ev.ClientIP); err != nil {
				v1Error(w, 400, "client_ip must be an IP address")
				return
			}
		}
		ev.SiteID, ev.ProbeID, ev.Source = siteID, probeID, source
		ev.IsMirrorTraffic = v1AuditSite(cfg.Mode, cfg.Rules.AuditOnly, cfg.Sites[siteIndex(cfg, siteID)].Mode, cfg.Sites[siteIndex(cfg, siteID)].RunMode) || ev.IsMirrorTraffic || ev.ClientIP == ""
		if ev.EventID == "" {
			ev.EventID = "evt_" + tx.NewID()
		}
		if ev.OccurredAt.IsZero() {
			ev.OccurredAt = s.now()
		}
		validated = append(validated, ev)
	}
	// Validate the complete batch before processing any member. Malformed later
	// entries must not leave earlier events with partial side effects.
	accepted := make([]string, 0, len(validated))
	for _, ev := range validated {
		out := center.ReportIngressEvent(ev)
		if !out.Accepted {
			v1JSON(w, 503, "partial", map[string]any{"accepted_event_ids": accepted, "rejected_event_id": ev.EventID})
			return
		}
		accepted = append(accepted, ev.EventID)
	}
	v1JSON(w, 200, "accepted", map[string]any{"accepted_event_ids": accepted, "probe_id": probeID, "processing": "synchronous_in_memory"})
}

type probeEventWire struct {
	fusion.Event
	OccurredAt json.RawMessage `json:"occurred_at"`
	AppPID     json.RawMessage `json:"app_pid"`
}

func decodeProbeEvent(raw []byte) (fusion.Event, error) {
	var wire probeEventWire
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&wire); err != nil {
		return fusion.Event{}, err
	}
	if len(wire.OccurredAt) != 0 && string(wire.OccurredAt) != "null" {
		var unix int64
		if err := json.Unmarshal(wire.OccurredAt, &unix); err == nil {
			wire.Event.OccurredAt = time.Unix(unix, 0).UTC()
		} else {
			var text string
			if json.Unmarshal(wire.OccurredAt, &text) != nil {
				return fusion.Event{}, fmt.Errorf("invalid occurred_at")
			}
			if n, e := strconv.ParseInt(text, 10, 64); e == nil {
				wire.Event.OccurredAt = time.Unix(n, 0).UTC()
			} else if t, e := time.Parse(time.RFC3339Nano, text); e == nil {
				wire.Event.OccurredAt = t
			} else {
				return fusion.Event{}, fmt.Errorf("invalid occurred_at")
			}
		}
	}
	if len(wire.AppPID) != 0 && string(wire.AppPID) != "null" {
		var text string
		if json.Unmarshal(wire.AppPID, &text) != nil {
			text = string(wire.AppPID)
		}
		n, err := strconv.Atoi(strings.Trim(text, `"`))
		if err != nil || n < 0 {
			return fusion.Event{}, fmt.Errorf("invalid app_pid")
		}
		wire.Event.AppPID = n
	}
	return wire.Event, nil
}

func v1AuditSite(global config.Mode, auditOnly bool, mode config.Mode, runMode string) bool {
	// Match the data plane: an explicit site mode overrides the global mode.
	// Audit-only and mirror remain unconditional enforcement restrictions.
	effective := strings.ToLower(string(mode))
	if effective == "" {
		effective = strings.ToLower(string(global))
	}
	return auditOnly || effective != string(config.ModeBlock) || runMode == "mirror"
}
