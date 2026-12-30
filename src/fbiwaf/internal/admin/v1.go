package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"fbiwaf/internal/cluster"
	"fbiwaf/internal/config"
	"fbiwaf/internal/fusion"
	"fbiwaf/internal/responsepage"
	"fbiwaf/internal/tx"
)

// Fusion remains optional so integrations implementing the legacy Runtime do
// not silently acquire an isolated, non-enforcing policy center.
func (s *Server) fusionCenter() *fusion.Center {
	if rt, ok := s.rt.(interface{ Fusion() *fusion.Center }); ok {
		return rt.Fusion()
	}
	return nil
}

func v1JSON(w http.ResponseWriter, code int, msg string, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		Data any    `json:"data"`
	}{code, msg, data})
}
func v1Error(w http.ResponseWriter, code int, msg string) { v1JSON(w, code, msg, nil) }
func v1Method(w http.ResponseWriter, r *http.Request, methods ...string) bool {
	for _, m := range methods {
		if r.Method == m {
			return true
		}
	}
	w.Header().Set("Allow", strings.Join(methods, ", "))
	v1Error(w, 405, "method not allowed")
	return false
}
func v1Decode(w http.ResponseWriter, r *http.Request, out any) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		v1Error(w, 415, "Content-Type must be application/json")
		return false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	if err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			v1Error(w, 413, "request body exceeds 1 MiB")
		} else {
			v1Error(w, 400, "cannot read request body")
		}
		return false
	}
	if trimmed := bytes.TrimSpace(body); len(trimmed) == 0 || trimmed[0] != '{' {
		v1Error(w, 400, "JSON object required")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err = dec.Decode(out); err == nil {
		var extra any
		err = dec.Decode(&extra)
		if errors.Is(err, io.EOF) {
			return true
		}
	}
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		v1Error(w, 413, "request body exceeds 1 MiB")
	} else {
		v1Error(w, 400, "invalid JSON, unknown fields or trailing content")
	}
	return false
}
func (s *Server) v1Auth(w http.ResponseWriter, r *http.Request, cfg *config.Config) bool {
	ip := peerIP(r)
	key := ip.String()
	now := s.now()
	if !s.lim.allow(key, now) {
		w.Header().Set("Retry-After", "60")
		v1Error(w, 429, "too many authentication failures")
		return false
	}
	// Reuse the legacy CIDR boundary even when using a Bearer credential.
	if !v1AllowedIP(ip, cfg.Admin.ManagementAllowedCIDR) {
		s.lim.fail(key, now)
		v1Error(w, 403, "management address not allowed")
		return false
	}
	header := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(header), "bearer ") {
		token := header[7:]
		if len(cfg.Admin.APIToken) < 32 || !ConstantTimeEqual(token, cfg.Admin.APIToken) {
			s.lim.fail(key, now)
			v1Error(w, 401, "invalid or disabled Bearer token")
			return false
		}
	} else if st := checkAccess(r, ip, cfg); st != 0 {
		s.lim.fail(key, now)
		if r.Header.Get("X-Requested-With") != "XMLHttpRequest" {
			w.Header().Set("WWW-Authenticate", `Basic realm="FBI-WAF Console", charset="UTF-8"`)
		}
		v1Error(w, st, "authentication required")
		return false
	}
	s.lim.reset(key)
	// Browser Basic credentials are ambient; disallow cross-origin mutations.
	if r.Method != "GET" && r.Method != "HEAD" {
		if origin := r.Header.Get("Origin"); origin != "" {
			u, e := url.Parse(origin)
			scheme := "http"
			if r.TLS != nil {
				scheme = "https"
			}
			if e != nil || u.Host != r.Host || u.Scheme != scheme {
				v1Error(w, 403, "cross-origin mutation denied")
				return false
			}
		}
		if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			v1Error(w, 403, "cross-site mutation denied")
			return false
		}
	}
	return true
}
func v1AllowedIP(ip netip.Addr, entries []string) bool {
	if len(entries) == 0 {
		return true
	}
	for _, raw := range entries {
		if a, e := netip.ParseAddr(raw); e == nil && a.Unmap() == ip.Unmap() {
			return true
		}
		if p, e := netip.ParsePrefix(raw); e == nil && p.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

func (s *Server) serveV1(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	defer func() {
		if rec := recover(); rec != nil {
			s.reportPanic(r, rec)
			v1Error(w, 500, "internal error")
		}
	}()
	cfg := s.rt.Config()
	if cfg == nil {
		v1Error(w, 503, "configuration unavailable")
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1")
	if r.Method == http.MethodPost && (path == "/rasp/events" || path == "/hips/events" || path == "/rasp/events/batch" || path == "/hips/events/batch" || path == "/rasp/heartbeat") {
		s.v1ProbeReport(w, r, path)
		return
	}
	if !s.v1Auth(w, r, cfg) {
		return
	}
	if r.ContentLength > MaxBodyBytes {
		v1Error(w, 413, "request body exceeds 1 MiB")
		return
	}
	switch {
	case path == "/auth/me" || path == "/tenants" || path == "/accounts":
		s.v1RootIdentity(w, r, cfg, path)
	case path == "/response-pages":
		s.v1ResponsePages(w, r)
	case path == "/response-pages/preview":
		s.v1ResponsePagesPreview(w, r)
	case path == "/sites":
		s.v1Sites(w, r)
	case strings.HasPrefix(path, "/sites/"):
		s.v1Site(w, r, strings.TrimPrefix(path, "/sites/"))
	case path == "/global/blacklist":
		s.v1Blacklist(w, r)
	case path == "/alerts":
		s.v1Alerts(w, r)
	case path == "/samples" || path == "/samples/export":
		s.v1Samples(w, r, path)
	case strings.HasPrefix(path, "/alerts/"):
		s.v1Alert(w, r, strings.TrimPrefix(path, "/alerts/"))
	case path == "/stats/overview":
		s.v1Overview(w, r)
	case path == "/stats/timeseries":
		s.v1Timeseries(w, r)
	case path == "/nodes":
		s.v1Nodes(w, r)
	case strings.HasPrefix(path, "/nodes/"):
		s.v1Node(w, r, strings.TrimPrefix(path, "/nodes/"))
	case path == "/rasp/probes":
		s.v1Probes(w, r)
	case strings.HasPrefix(path, "/rasp/probes/"):
		s.v1Probe(w, r, strings.TrimPrefix(path, "/rasp/probes/"))
	case path == "/hips/events":
		s.v1HIPSEvents(w, r)
	case path == "/system/health":
		s.v1SystemHealth(w, r)
	case strings.HasPrefix(path, "/evidence/"):
		s.v1Evidence(w, r, strings.TrimPrefix(path, "/evidence/"))
	case path == "/system/license":
		s.v1SystemLicense(w, r)
	case path == "/rules" || strings.HasPrefix(path, "/rules/"):
		s.v1Rules(w, r, path)
	case path == "/webhook":
		s.handleV1Webhook(w, r)
	case path == "/rate-limit":
		s.v1GlobalRateLimit(w, r)
	case path == "/rate-limit/logs":
		s.v1RateLimitLogs(w, r, "")
	case path == "/rate-limit/unban":
		s.v1RateLimitUnban(w, r, "")
	case path == "/custom-rules":
		s.v1CustomRules(w, r, "")
	case path == "/custom-rules/reorder":
		s.v1CustomRulesReorder(w, r, "")
	case path == "/custom-rules/test":
		s.v1CustomRulesSandboxTest(w, r)
	case path == "/custom-rules/penalties":
		s.v1CustomRulePenalties(w, r)
	case path == "/custom-rules/penalties/unban":
		s.v1CustomRulePenaltiesUnban(w, r)
	case path == "/ip-groups":
		s.v1IPGroups(w, r)
	case path == "/acl-policy":
		s.v1ACLPolicy(w, r)
	case path == "/site-auth/approvals":
		s.v1SiteAuthApprovals(w, r)
	case path == "/site-auth/approvals/decide":
		s.v1SiteAuthApprovalsDecide(w, r)
	case path == "/system/syslog":
		s.v1SystemSyslog(w, r)
	case path == "/system/retention":
		s.v1SystemRetention(w, r)
	case path == "/system/console-cert":
		s.v1SystemConsoleCert(w, r)
	case path == "/system/console-cert/selfsign":
		s.v1SystemConsoleCertSelfSign(w, r)
	case path == "/system/metrics":
		s.v1SystemMetrics(w, r)
	case path == "/system/console-shield":
		s.v1SystemConsoleShield(w, r)
	case path == "/certs/acme":
		s.v1CertsACME(w, r)
	case path == "/certs/acme/obtain":
		s.v1CertsACMEObtain(w, r)
	case path == "/certs/acme/renew":
		s.v1CertsACMERenew(w, r)
	case path == "/certs/upload":
		s.v1CertsUpload(w, r)
	case path == "/certs/apply-console":
		s.v1CertsApplyConsole(w, r)
	case path == "/certs/download":
		s.v1CertsDownload(w, r)
	case path == "/seclang/analyze":
		s.v1SecLangAnalyze(w, r)
	case path == "/seclang/exceptions":
		s.v1SecLangExceptions(w, r)
	case path == "/user-groups":
		s.v1UserGroups(w, r)
	case path == "/console-users":
		s.v1ConsoleUsers(w, r)
	case path == "/auth/credentials":
		s.v1AuthCredentials(w, r)
	case path == "/auth/vault":
		s.v1AuthVault(w, r)
	case path == "/auth/vault/upgrade":
		s.v1AuthVaultUpgrade(w, r)
	case path == "/ai/provider":
		s.v1AIProvider(w, r)
	case path == "/ai/provider/test":
		s.v1AIProviderTest(w, r)
	case path == "/ai/models":
		s.v1AIModels(w, r)
	case path == "/ai/prompts":
		s.v1AIPrompts(w, r, false)
	case path == "/ai/prompts/reset":
		s.v1AIPrompts(w, r, true)
	case path == "/ai/tasks":
		s.v1AITasks(w, r, "")
	case strings.HasPrefix(path, "/ai/tasks/"):
		s.v1AITasks(w, r, strings.TrimPrefix(path, "/ai/tasks/"))
	case path == "/semantic-modules":
		s.v1SemanticModules(w, r, "")
	case path == "/feedhub":
		s.v1FeedHub(w, r)
	case path == "/feedhub/sync":
		s.v1FeedHubSync(w, r)
	case path == "/feedhub/config":
		s.v1FeedHubConfig(w, r)
	case path == "/analytics/overview":
		s.v1AnalyticsOverview(w, r)
	case path == "/bigscreen/shares":
		s.v1BigscreenShares(w, r)
	case path == "/system/self-test":
		s.v1SystemSelfTest(w, r)
	case path == "/system/config-export":
		s.v1SystemConfigExport(w, r)
	case path == "/system/config-import":
		s.v1SystemConfigImport(w, r)
	case path == "/system/reset-defaults":
		s.v1SystemResetDefaults(w, r)
	case path == "/system/notify-channels":
		s.v1SystemNotifyChannels(w, r)
	case path == "/system/api-token/rotate":
		s.v1SystemAPITokenRotate(w, r)
	case path == "/policy-snapshot" || path == "/policy-snapshot/compile" || path == "/policy-snapshot/rollback":
		s.v1PolicySnapshot(w, r, path)
	case path == "/events/aggregated":
		s.v1EventsAggregated(w, r)
	case path == "/analytics/reports":
		s.v1AnalyticsReports(w, r)
	case path == "/cms-profiles":
		s.v1CMSProfiles(w, r)
	case path == "/geoip":
		s.v1GeoIP(w, r)
	case path == "/bot-policy":
		s.v1BotPolicy(w, r)
	case path == "/semantic-packs":
		s.v1SemanticPacks(w, r)
	case path == "/approvals" || strings.HasPrefix(path, "/approvals/"):
		s.v1Approvals(w, r, path)
	case path == "/crs4/catalog" || path == "/crs4/policy":
		s.v1CRS4(w, r, path)
	case path == "/semantic/inspect":
		s.v1SemanticInspect(w, r)
	case path == "/semantic/smart" || strings.HasPrefix(path, "/semantic/smart/"):
		s.v1SemanticSmart(w, r, path)
	case path == "/baseline" || strings.HasPrefix(path, "/baseline/"):
		s.v1Baseline(w, r, path)
	case path == "/dlp/policy" || path == "/dlp/test":
		s.v1DLP(w, r, path)
	case path == "/cluster/origin-check" || path == "/cluster/ban-broadcast":
		s.v1ClusterOps(w, r, path)
	case path == "/autoevolve" || strings.HasPrefix(path, "/autoevolve/"):
		s.v1AutoEvolve(w, r, path)
	case path == "/zeroday" || path == "/zeroday/test":
		s.v1ZeroDay(w, r, path)
	case path == "/enterprise-shield":
		s.handleEnterpriseShield(w, r)
	default:
		v1Error(w, 404, "endpoint not found")
	}
}

func (s *Server) restoreConfigSecrets(body []byte) ([]byte, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	cur := s.rt.Config()
	if cur == nil {
		return nil, fmt.Errorf("configuration unavailable")
	}
	if err := preserveIdentityConfig(doc, cur); err != nil {
		return nil, err
	}
	if rawUsers, ok := doc["console_users"]; ok && len(cur.ConsoleUsers) > 0 {
		var users []map[string]json.RawMessage
		if json.Unmarshal(rawUsers, &users) == nil {
			byID := make(map[string]string, len(cur.ConsoleUsers))
			byName := make(map[string]string, len(cur.ConsoleUsers))
			for _, u := range cur.ConsoleUsers {
				if u.ID != "" {
					byID[u.ID] = u.PasswordHash
				}
				if u.Username != "" {
					byName[strings.ToLower(u.Username)] = u.PasswordHash
				}
			}
			changed := false
			for i := range users {
				var pw string
				if json.Unmarshal(users[i]["password_hash"], &pw) == nil && pw == RedactedPassword {
					var id, uname string
					_ = json.Unmarshal(users[i]["id"], &id)
					_ = json.Unmarshal(users[i]["username"], &uname)
					orig := byID[id]
					if orig == "" {
						orig = byName[strings.ToLower(uname)]
					}
					if orig != "" {
						users[i]["password_hash"], _ = json.Marshal(orig)
						changed = true
					}
				}
			}
			if changed {
				doc["console_users"], _ = json.Marshal(users)
			}
		}
	}
	if rawAPI, ok := doc["api_shield"]; ok && cur.APIShield != nil && cur.APIShield.JWTHMACSecret != "" {
		var m map[string]json.RawMessage
		if json.Unmarshal(rawAPI, &m) == nil {
			var sec string
			if json.Unmarshal(m["jwt_hmac_secret"], &sec) == nil && sec == RedactedPassword {
				m["jwt_hmac_secret"], _ = json.Marshal(cur.APIShield.JWTHMACSecret)
				doc["api_shield"], _ = json.Marshal(m)
			}
		}
	}
	if rawSites, ok := doc["sites"]; ok && len(cur.Sites) > 0 {
		var sites []map[string]json.RawMessage
		if json.Unmarshal(rawSites, &sites) == nil {
			byID := make(map[string]config.Site, len(cur.Sites))
			for _, st := range cur.Sites {
				byID[st.ID] = st
			}
			changed := false
			for i := range sites {
				var id string
				_ = json.Unmarshal(sites[i]["id"], &id)
				prev, ok := byID[id]
				if !ok {
					continue
				}
				var oas string
				if json.Unmarshal(sites[i]["origin_auth_secret"], &oas) == nil && oas == RedactedPassword && prev.OriginAuthSecret != "" {
					sites[i]["origin_auth_secret"], _ = json.Marshal(prev.OriginAuthSecret)
					changed = true
				}
				if rawSA, exists := sites[i]["api_shield"]; exists && prev.APIShield != nil && prev.APIShield.JWTHMACSecret != "" {
					var m map[string]json.RawMessage
					if json.Unmarshal(rawSA, &m) == nil {
						var sec string
						if json.Unmarshal(m["jwt_hmac_secret"], &sec) == nil && sec == RedactedPassword {
							m["jwt_hmac_secret"], _ = json.Marshal(prev.APIShield.JWTHMACSecret)
							sites[i]["api_shield"], _ = json.Marshal(m)
							changed = true
						}
					}
				}
			}
			if changed {
				doc["sites"], _ = json.Marshal(sites)
			}
		}
	}
	for section, fields := range map[string]map[string]string{"admin": {"password": cur.Admin.Password, "secret": cur.Admin.Secret, "api_token": cur.Admin.APIToken}, "sync": {"token": cur.Sync.Token}, "webhook": {"secret": cur.Webhook.Secret}} {
		if raw, ok := doc[section]; ok {
			var values map[string]json.RawMessage
			if err := json.Unmarshal(raw, &values); err != nil {
				return nil, err
			}
			for name, secret := range fields {
				var value string
				if json.Unmarshal(values[name], &value) == nil && value == RedactedPassword {
					values[name], _ = json.Marshal(secret)
				}
			}
			doc[section], _ = json.Marshal(values)
		}
	}
	return json.Marshal(doc)
}

type v1SiteInput struct {
	ID               string                  `json:"id"`
	TenantID         *string                 `json:"tenant_id,omitempty"`
	Name             string                  `json:"name"`
	Domain           string                  `json:"domain"`
	Domains          []string                `json:"domains"`
	Upstream         string                  `json:"upstream"`
	Upstreams        []config.UpstreamTarget `json:"upstreams,omitempty"`
	UpstreamHost     string                  `json:"upstream_host,omitempty"`
	UpstreamHostMode string                  `json:"upstream_host_mode,omitempty"`
	LoadBalance      string                  `json:"load_balance,omitempty"`
	ForceHTTPS       bool                    `json:"force_https,omitempty"`
	OriginAuthSecret string                  `json:"origin_auth_secret,omitempty"`
	Enable           *bool                   `json:"enable"`
	Mode             config.Mode             `json:"mode"`
	RunMode          string                  `json:"run_mode"`
	Fusion           *fusion.Policy          `json:"fusion"`
	Whitelist        []string                `json:"whitelist"`
	SSL              config.SSL              `json:"ssl"`
	Dynamic          bool                    `json:"dynamic"`
	LinkCrypt        bool                    `json:"link_crypt"`
	Tamper           bool                    `json:"tamper"`
	TamperAutoRestore bool                   `json:"tamper_auto_restore,omitempty"`
	TamperGlob       []string                `json:"tamper_glob"`
	Hotlink          config.Hotlink          `json:"hotlink"`
	CC               config.CC               `json:"cc"`
	Tags             []string                `json:"tags"`
	ResponsePages    *responsepage.Config    `json:"response_pages,omitempty"`
}

func v1SiteRow(st config.Site) map[string]any {
	if st.OriginAuthSecret != "" {
		st.OriginAuthSecret = RedactedPassword
	}
	if st.APIShield != nil && st.APIShield.JWTHMACSecret != "" {
		ac := *st.APIShield
		ac.JWTHMACSecret = RedactedPassword
		st.APIShield = &ac
	}
	b, _ := json.Marshal(st)
	row := map[string]any{}
	_ = json.Unmarshal(b, &row)
	row["enable"] = st.Mode != config.ModeOff
	row["fusion_enabled"] = st.Fusion != nil
	return row
}
func (in v1SiteInput) site(id string) (config.Site, error) {
	if in.ID != "" && in.ID != id {
		return config.Site{}, fmt.Errorf("body id differs from path")
	}
	domains := in.Domains
	if in.Domain != "" {
		if len(domains) > 0 {
			return config.Site{}, fmt.Errorf("use domain or domains, not both")
		}
		domains = []string{in.Domain}
	}
	if !validSiteID(id) || len(domains) == 0 || len(domains) > 128 {
		return config.Site{}, fmt.Errorf("valid id and 1-128 domains are required")
	}
	for i, d := range domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if !v1Domain(d) {
			return config.Site{}, fmt.Errorf("invalid domain")
		}
		domains[i] = d
	}
	primaryUpstream := strings.TrimSpace(in.Upstream)
	cleanUpstreams := make([]config.UpstreamTarget, 0, len(in.Upstreams))
	for _, t := range in.Upstreams {
		t.URL = strings.TrimSpace(t.URL)
		t.Host = strings.TrimSpace(t.Host)
		if t.URL == "" {
			continue
		}
		if len(t.URL) > 4096 {
			return config.Site{}, fmt.Errorf("upstream url too long")
		}
		tu, err := url.Parse(t.URL)
		if err != nil || tu.Hostname() == "" || tu.User != nil || (tu.Scheme != "http" && tu.Scheme != "https") || tu.Fragment != "" {
			return config.Site{}, fmt.Errorf("upstream target %q must be an HTTP(S) URL without credentials or fragment", t.URL)
		}
		cleanUpstreams = append(cleanUpstreams, t)
		if primaryUpstream == "" && t.IsEnabled() {
			primaryUpstream = t.URL
		}
	}
	if primaryUpstream == "" && len(cleanUpstreams) > 0 {
		primaryUpstream = cleanUpstreams[0].URL
	}
	u, e := url.Parse(primaryUpstream)
	if e != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Fragment != "" {
		return config.Site{}, fmt.Errorf("upstream must be an HTTP(S) URL without credentials or fragment")
	}
	if len(in.Name) > 256 || len(primaryUpstream) > 4096 {
		return config.Site{}, fmt.Errorf("site field too long")
	}
	mode := in.Mode
	if mode == "" {
		mode = config.ModeBlock
	}
	if mode != config.ModeOff && mode != config.ModeMonitor && mode != config.ModeBlock {
		return config.Site{}, fmt.Errorf("mode must be off, monitor or block")
	}
	if in.RunMode != "" && in.RunMode != "reverse_proxy" && in.RunMode != "mirror" && in.RunMode != "cloud_gateway" {
		return config.Site{}, fmt.Errorf("run_mode must be reverse_proxy, mirror or cloud_gateway")
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = id
	}
	if strings.ContainsAny(name, "\r\n\x00") {
		return config.Site{}, fmt.Errorf("invalid site name")
	}
	if in.Enable != nil {
		if !*in.Enable {
			mode = config.ModeOff
		} else if mode == config.ModeOff {
			mode = config.ModeBlock
		}
	}
	if in.Fusion != nil {
		if e := in.Fusion.Validate(); e != nil {
			return config.Site{}, e
		}
	}
	if err := config.ValidateTamperGlobs(in.TamperGlob); err != nil {
		return config.Site{}, err
	}
	if err := config.ValidateHotlink(in.Hotlink); err != nil {
		return config.Site{}, err
	}
	if in.ResponsePages != nil {
		if err := responsepage.Validate(*in.ResponsePages); err != nil {
			return config.Site{}, fmt.Errorf("response_pages: %w", err)
		}
	}
	tenant := ""
	if in.TenantID != nil {
		tenant = *in.TenantID
	}
	st := config.Site{
		ID:                id,
		TenantID:          tenant,
		Name:              name,
		Domains:           domains,
		Upstream:          primaryUpstream,
		Upstreams:         cleanUpstreams,
		UpstreamHost:      strings.TrimSpace(in.UpstreamHost),
		UpstreamHostMode:  strings.TrimSpace(in.UpstreamHostMode),
		LoadBalance:       strings.TrimSpace(in.LoadBalance),
		ForceHTTPS:        in.ForceHTTPS,
		OriginAuthSecret:  strings.TrimSpace(in.OriginAuthSecret),
		Mode:              mode,
		RunMode:           in.RunMode,
		Fusion:            in.Fusion,
		Whitelist:         in.Whitelist,
		SSL:               in.SSL,
		Dynamic:           in.Dynamic,
		LinkCrypt:         in.LinkCrypt,
		Tamper:            in.Tamper,
		TamperAutoRestore: in.TamperAutoRestore,
		TamperGlob:        in.TamperGlob,
		Hotlink:           in.Hotlink,
		CC:                in.CC,
		Tags:              in.Tags,
		ResponsePages:     in.ResponsePages,
	}
	if err := config.ValidateSiteUpstreams(&st); err != nil {
		return config.Site{}, err
	}
	return st, nil
}
func v1Domain(d string) bool {
	if len(d) == 0 || len(d) > 253 || strings.ContainsAny(d, "/:?#@\r\n\x00 ") {
		return false
	}
	if netipAddr, e := netip.ParseAddr(d); e == nil {
		return netipAddr.Zone() == ""
	}
	d = strings.TrimPrefix(d, "*.")
	for _, label := range strings.Split(d, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	return true
}
func (s *Server) v1Mutation(w http.ResponseWriter, err error, data any) {
	if errors.Is(err, errNotFound) {
		v1Error(w, 404, "object not found")
	} else if errors.Is(err, errV1Conflict) {
		v1Error(w, 409, "object already exists")
	} else if errors.Is(err, errPolicyCommit) {
		v1Error(w, 503, "policy commit failed; inspect controller state diagnostics")
	} else if err != nil {
		v1Error(w, 400, "change rejected: "+err.Error())
	} else {
		v1JSON(w, 200, "ok", data)
	}
}

var errV1Conflict = errors.New("conflict")

func (s *Server) v1Sites(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET", "POST") {
		return
	}
	if r.Method == "GET" {
		rows := make([]map[string]any, 0)
		for _, st := range s.rt.Config().Sites {
			rows = append(rows, v1SiteRow(st))
		}
		v1JSON(w, 200, "ok", map[string]any{"sites": rows})
		return
	}
	var in v1SiteInput
	if !v1Decode(w, r, &in) {
		return
	}
	id := in.ID
	if id == "" {
		id = "site-" + tx.NewID()
	}
	st, e := in.site(id)
	if e != nil {
		v1Error(w, 400, e.Error())
		return
	}
	if st.Fusion == nil {
		p := fusion.DefaultPolicy()
		st.Fusion = &p
	}
	e = s.mutate(func(c *config.Config) error {
		if siteIndex(c, id) >= 0 {
			return errV1Conflict
		}
		if len(c.Sites) >= 1000 {
			return fmt.Errorf("site capacity reached")
		}
		c.Sites = append(c.Sites, st)
		return checkSites(c)
	})
	s.v1Mutation(w, e, v1SiteRow(st))
}
func (s *Server) v1Site(w http.ResponseWriter, r *http.Request, rest string) {
	parts := strings.Split(rest, "/")
	id := parts[0]
	if !validSiteID(id) {
		v1Error(w, 400, "invalid site id")
		return
	}
	if len(parts) == 3 {
		switch parts[1] + "/" + parts[2] {
		case "tamper/baselines":
			s.v1TamperBaselines(w, r, id)
		case "waiting-room/stats":
			s.v1SiteWaitingRoomStats(w, r, id)
		case "waiting-room/drain":
			s.v1SiteWaitingRoomDrain(w, r, id)
		case "rate-limit/logs":
			s.v1RateLimitLogs(w, r, id)
		case "rate-limit/unban":
			s.v1RateLimitUnban(w, r, id)
		case "replay-protection/stats":
			s.v1SiteReplayProtectionStats(w, r, id)
		case "custom-rules/reorder":
			s.v1CustomRulesReorder(w, r, id)
		default:
			v1Error(w, 404, "endpoint not found")
		}
		return
	}
	if len(parts) == 2 {
		switch parts[1] {
		case "policy":
			s.v1Policy(w, r, id)
		case "whitelist":
			s.v1Whitelist(w, r, id)
		case "waiting-room":
			s.v1SiteWaitingRoom(w, r, id)
		case "rate-limit":
			s.v1SiteRateLimit(w, r, id)
		case "replay-protection":
			s.v1SiteReplayProtection(w, r, id)
		case "custom-rules":
			s.v1CustomRules(w, r, id)
		case "auth":
			s.v1SiteAuth(w, r, id)
		case "maintenance":
			s.v1SiteMaintenance(w, r, id)
		case "semantic-modules":
			s.v1SemanticModules(w, r, id)
		case "diagnose":
			s.v1SiteDiagnose(w, r, id)
		case "upstreams":
			s.v1SiteUpstreams(w, r, id)
		case "guards":
			s.v1SiteGuards(w, r, id)
		case "hw-mode":
			s.v1SiteHWMode(w, r, id)
		default:
			v1Error(w, 404, "endpoint not found")
		}
		return
	}
	if len(parts) != 1 {
		v1Error(w, 404, "endpoint not found")
		return
	}
	if !v1Method(w, r, "GET", "PUT", "DELETE") {
		return
	}
	cfg := s.rt.Config()
	i := siteIndex(cfg, id)
	if i < 0 {
		v1Error(w, 404, "site not found")
		return
	}
	if r.Method == "GET" {
		v1JSON(w, 200, "ok", v1SiteRow(cfg.Sites[i]))
		return
	}
	var st config.Site
	var tenantSpecified bool
	if r.Method == "PUT" {
		var in v1SiteInput
		if !v1Decode(w, r, &in) {
			return
		}
		var e error
		tenantSpecified = in.TenantID != nil
		st, e = in.site(id)
		if e != nil {
			v1Error(w, 400, e.Error())
			return
		}
	}
	e := s.mutate(func(c *config.Config) error {
		i := siteIndex(c, id)
		if i < 0 {
			return errNotFound
		}
		if r.Method == "DELETE" {
			if len(c.Sites) <= 1 {
				return fmt.Errorf("at least one site is required")
			}
			c.Sites = append(c.Sites[:i], c.Sites[i+1:]...)
		} else {
			prev := c.Sites[i]
			if !tenantSpecified {
				st.TenantID = prev.TenantID
			}
			if st.Fusion == nil {
				st.Fusion = prev.Fusion
			}
			if st.WaitingRoom == nil {
				st.WaitingRoom = prev.WaitingRoom
			}
			if st.RateLimit == nil {
				st.RateLimit = prev.RateLimit
			}
			if st.ReplayProtection == nil {
				st.ReplayProtection = prev.ReplayProtection
			}
			if len(st.CustomRules) == 0 {
				st.CustomRules = prev.CustomRules
			}
			if st.SiteAuth == nil {
				st.SiteAuth = prev.SiteAuth
			}
			if st.Maintenance == nil {
				st.Maintenance = prev.Maintenance
			}
			if st.SemanticModules == nil {
				st.SemanticModules = prev.SemanticModules
			}
			if len(st.CMSProfiles) == 0 {
				st.CMSProfiles = prev.CMSProfiles
			}
			if st.Guards == nil {
				st.Guards = prev.Guards
			}
			if st.APIShield == nil {
				st.APIShield = prev.APIShield
			}
			if st.BotRisk == nil {
				st.BotRisk = prev.BotRisk
			}
			if st.PageShield == nil {
				st.PageShield = prev.PageShield
			}
			if st.UploadGuard == nil {
				st.UploadGuard = prev.UploadGuard
			}
			if st.UpstreamType == "" {
				st.UpstreamType = prev.UpstreamType
				st.StaticRoot = prev.StaticRoot
				st.RedirectTarget = prev.RedirectTarget
				st.RedirectCode = prev.RedirectCode
			}
			if st.OriginAuthSecret == "" || st.OriginAuthSecret == RedactedPassword {
				st.OriginAuthSecret = prev.OriginAuthSecret
			}
			c.Sites[i] = st
		}
		return checkSites(c)
	})
	s.v1Mutation(w, e, map[string]any{"id": id, "saved": true})
}
func (s *Server) v1Policy(w http.ResponseWriter, r *http.Request, id string) {
	if !v1Method(w, r, "GET", "PUT") {
		return
	}
	cfg := s.rt.Config()
	i := siteIndex(cfg, id)
	if i < 0 {
		v1Error(w, 404, "site not found")
		return
	}
	if r.Method == "GET" {
		p := fusion.DefaultPolicy()
		if center := s.fusionCenter(); center != nil {
			p = center.Policy(id)
		}
		if cfg.Sites[i].Fusion != nil {
			p = cfg.Sites[i].Fusion.Clone()
		}
		v1JSON(w, 200, "ok", p)
		return
	}
	// PUT overlays explicitly supplied fields on the current snapshot, preserving
	// omitted module switches while allowing explicit false and TTL zero.
	var patch json.RawMessage
	if !v1Decode(w, r, &patch) {
		return
	}
	var saved fusion.Policy
	e := s.mutate(func(c *config.Config) error {
		i := siteIndex(c, id)
		if i < 0 {
			return errNotFound
		}
		// Read and overlay inside mutate's serialization lock. Reading p before
		// acquiring configMu makes concurrent partial updates lose each other's
		// fields (both requests would patch the same stale snapshot).
		p := fusion.DefaultPolicy()
		if c.Sites[i].Fusion != nil {
			p = c.Sites[i].Fusion.Clone()
		} else if center := s.fusionCenter(); center != nil {
			p = center.Policy(id)
		}
		dec := json.NewDecoder(bytes.NewReader(patch))
		dec.DisallowUnknownFields()
		if e := dec.Decode(&p); e != nil {
			return fmt.Errorf("invalid policy fields")
		}
		if e := p.Validate(); e != nil {
			return e
		}
		q := p.Clone()
		c.Sites[i].Fusion = &q
		saved = p
		return nil
	})
	s.v1Mutation(w, e, saved)
}
func (s *Server) v1Whitelist(w http.ResponseWriter, r *http.Request, id string) {
	if !v1Method(w, r, "GET", "POST", "DELETE") {
		return
	}
	cfg := s.rt.Config()
	i := siteIndex(cfg, id)
	if i < 0 {
		v1Error(w, 404, "site not found")
		return
	}
	p := fusion.DefaultPolicy()
	if cfg.Sites[i].Fusion != nil {
		p = cfg.Sites[i].Fusion.Clone()
	}
	if r.Method == "GET" {
		v1JSON(w, 200, "ok", map[string]any{"ips": p.GlobalWhitelistIP, "paths": p.SiteWhitelistPath, "parameters": p.ParameterWhitelist, "legacy_paths": cfg.Sites[i].Whitelist})
		return
	}
	var in struct {
		Type  string          `json:"type"`
		Value json.RawMessage `json:"value"`
		Entry json.RawMessage `json:"entry"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	var value string
	var entry fusion.ParameterWhitelistEntry
	if in.Type == "parameter" {
		if len(in.Value) != 0 || len(in.Entry) == 0 || bytes.Equal(bytes.TrimSpace(in.Entry), []byte("null")) {
			v1Error(w, 400, "parameter type requires entry and forbids value")
			return
		}
		dec := json.NewDecoder(bytes.NewReader(in.Entry))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&entry); err != nil {
			v1Error(w, 400, "invalid parameter whitelist entry")
			return
		}
		if err := entry.Validate(); err != nil {
			v1Error(w, 400, err.Error())
			return
		}
	} else if len(in.Entry) != 0 || len(in.Value) == 0 || bytes.Equal(bytes.TrimSpace(in.Value), []byte("null")) || json.Unmarshal(in.Value, &value) != nil {
		v1Error(w, 400, "ip/path type requires value and forbids entry")
		return
	}
	if len(value) > 2048 {
		v1Error(w, 400, "whitelist value too long")
		return
	}
	switch in.Type {
	case "ip":
		if !validCIDROrIP(value) {
			v1Error(w, 400, "invalid IP or CIDR")
			return
		}
	case "path":
		if !strings.HasPrefix(value, "/") || strings.ContainsAny(value, "?#\r\n\x00") {
			v1Error(w, 400, "invalid path")
			return
		}
	case "parameter":
	default:
		v1Error(w, 400, "type must be ip, path or parameter")
		return
	}
	e := s.mutate(func(c *config.Config) error {
		i := siteIndex(c, id)
		if i < 0 {
			return errNotFound
		}
		p := fusion.DefaultPolicy()
		if c.Sites[i].Fusion != nil {
			p = c.Sites[i].Fusion.Clone()
		}
		if in.Type == "parameter" {
			next := make([]fusion.ParameterWhitelistEntry, 0, len(p.ParameterWhitelist))
			found := false
			for _, existing := range p.ParameterWhitelist {
				if existing.Equal(entry) {
					found = true
					if r.Method == "DELETE" {
						continue
					}
				}
				next = append(next, existing)
			}
			if r.Method == "POST" && !found {
				next = append(next, entry)
			}
			if r.Method == "DELETE" && !found {
				return errNotFound
			}
			p.ParameterWhitelist = next
			if err := p.Validate(); err != nil {
				return err
			}
			q := p.Clone()
			c.Sites[i].Fusion = &q
			return nil
		}
		values := &p.SiteWhitelistPath
		if in.Type == "ip" {
			values = &p.GlobalWhitelistIP
		}
		next := make([]string, 0)
		found := false
		for _, v := range *values {
			if v == value {
				found = true
				if r.Method == "DELETE" {
					continue
				}
			}
			next = append(next, v)
		}
		if r.Method == "POST" && !found {
			if len(next) >= 1000 {
				return fmt.Errorf("whitelist capacity reached")
			}
			next = append(next, value)
		}
		if r.Method == "DELETE" && !found {
			return errNotFound
		}
		*values = next
		if e := p.Validate(); e != nil {
			return e
		}
		c.Sites[i].Fusion = &p
		return nil
	})
	s.v1Mutation(w, e, map[string]any{"saved": true})
}

func (s *Server) v1Nodes(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET") {
		return
	}
	host, e := os.Hostname()
	if e != nil {
		host = ""
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	node := map[string]any{"id": host, "hostname": host, "local": true, "status": "serving", "version": config.Version, "go_version": runtime.Version(), "os": runtime.GOOS, "arch": runtime.GOARCH, "num_cpu": runtime.NumCPU(), "goroutines": runtime.NumGoroutine(), "heap_alloc_bytes": m.HeapAlloc, "uptime_s": int64(time.Since(startedAt).Seconds()), "qps": nil, "latency_p50_ms": nil, "latency_p95_ms": nil, "latency_p99_ms": nil}
	if lg := s.rt.Log(); lg != nil {
		metrics := lg.Metrics(time.Now(), time.Minute)
		node["qps"], node["latency_p50_ms"], node["latency_p95_ms"], node["latency_p99_ms"] = metrics.QPS, metrics.P50, metrics.P95, metrics.P99
		node["metrics"] = metrics
	}
	nodes := []any{node}
	clusterSupported := false
	partial := false
	if s.nodes != nil {
		clusterSupported = true
		partial = true // heartbeat registry cannot prove every configured node has contacted us
		selfID, hasSelf := s.nodes.Self()
		for _, remote := range s.nodes.List() {
			if hasSelf && remote.ID == selfID {
				continue
			}
			if remote.Status != "online" {
				remote.Metrics = cluster.Metrics{}
			}
			nodes = append(nodes, map[string]any{"id": remote.ID, "cluster_id": remote.Cluster, "local": false, "status": remote.Status, "last_seen": remote.LastSeen, "qps": remote.Metrics.QPS, "latency_p95_ms": remote.Metrics.P95, "latency_samples": remote.Metrics.Samples, "metrics": remote.Metrics, "metrics_scope": "reported_local_audit_window"})
		}
	}
	v1JSON(w, 200, "ok", map[string]any{"nodes": nodes, "cluster_supported": clusterSupported, "partial": partial, "remote_drain_supported": false})
}
