package apishield

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// Config controls API Shield (GraphQL, JWT, REST Schema & Shadow-API Discovery).
type Config struct {
	Enabled                 bool          `json:"enabled"`
	ObserveOnly             bool          `json:"observe_only,omitempty"`
	APIPrefixes             []string      `json:"api_prefixes,omitempty"`             // default: ["/api/", "/graphql", "/v1/", "/v2/"]
	GraphQLPaths            []string      `json:"graphql_paths,omitempty"`            // default: ["/graphql", "/api/graphql"]
	GraphQLMaxDepth         int           `json:"graphql_max_depth,omitempty"`        // default: 8
	GraphQLMaxAliases       int           `json:"graphql_max_aliases,omitempty"`      // default: 15
	GraphQLMaxFields        int           `json:"graphql_max_fields,omitempty"`       // default: 80
	GraphQLMaxBatch         int           `json:"graphql_max_batch,omitempty"`        // default: 5
	GraphQLBlockIntrospect  bool          `json:"graphql_block_introspect,omitempty"` // block __schema / __type
	JWTValidate             bool          `json:"jwt_validate,omitempty"`             // validate Authorization: Bearer JWTs
	JWTAllowedAlgs          []string      `json:"jwt_allowed_algs,omitempty"`         // default: ["HS256","HS384","HS512","RS256","ES256","EdDSA"]
	JWTHMACSecret           string        `json:"jwt_hmac_secret,omitempty"`          // optional HMAC verification secret
	JWTRequiredIssuer       string        `json:"jwt_required_issuer,omitempty"`
	JWTRequiredAudience     string        `json:"jwt_required_audience,omitempty"`
	MaxJSONDepth            int           `json:"max_json_depth,omitempty"`  // default: 24 (anti-JSON DoS)
	MaxJSONKeys             int           `json:"max_json_keys,omitempty"`   // default: 500
	StrictSchema            bool          `json:"strict_schema,omitempty"`   // block undocumented shadow API routes
	AllowedEndpoints        []EndpointDef `json:"allowed_endpoints,omitempty"`
	DiscoverShadowAPIs      bool          `json:"discover_shadow_apis,omitempty"`
}

// EndpointDef describes one documented OpenAPI/REST endpoint in the allowlist.
type EndpointDef struct {
	Method      string   `json:"method"`                 // GET, POST, PUT, DELETE, *
	PathPrefix  string   `json:"path_prefix"`            // exact or prefix path e.g. /api/v1/orders
	RequireAuth bool     `json:"require_auth,omitempty"` // require Authorization or Cookie
	ContentType []string `json:"content_type,omitempty"` // allowed content-types for bodies
}

// Finding represents one API Shield violation.
type Finding struct {
	RuleID   string `json:"rule_id"`
	Category string `json:"category"` // graphql | jwt | schema | json_dos
	Severity string `json:"severity"` // HIGH | CRITICAL | MEDIUM
	Reason   string `json:"reason"`
	Status   int    `json:"status"`
}

// DiscoveredAPI represents an automatically discovered API endpoint.
type DiscoveredAPI struct {
	Method        string    `json:"method"`
	PathTemplate  string    `json:"path_template"`
	Documented    bool      `json:"documented"`
	Shadow        bool      `json:"shadow"`
	AuthSeen      bool      `json:"auth_seen"`
	UnauthSeen    bool      `json:"unauth_seen"`
	Hits          int64     `json:"hits"`
	LastSeen      time.Time `json:"last_seen"`
	ContentTypes  []string  `json:"content_types,omitempty"`
}

// Stats summarizes API Shield telemetry.
type Stats struct {
	Enabled         bool            `json:"enabled"`
	Inspected       int64           `json:"inspected"`
	Blocked         int64           `json:"blocked"`
	GraphQLViolated int64           `json:"graphql_violated"`
	JWTViolated     int64           `json:"jwt_violated"`
	SchemaViolated  int64           `json:"schema_violated"`
	DiscoveredCount int             `json:"discovered_count"`
	ShadowCount     int             `json:"shadow_count"`
	Endpoints       []DiscoveredAPI `json:"endpoints"`
}

type discoveredRec struct {
	method       string
	pathTemplate string
	documented   bool
	authSeen     bool
	unauthSeen   bool
	hits         int64
	lastSeen     time.Time
	ctypes       map[string]struct{}
}

// Shield evaluates GraphQL, JWT, JSON DoS, and OpenAPI schema/shadow-API policies.
type Shield struct {
	mu         sync.RWMutex
	cfg        Config
	discovered map[string]*discoveredRec
	inspected  int64
	blocked    int64
	gqlHits    int64
	jwtHits    int64
	schemaHits int64
}

const maxDiscoveredEndpoints = 2048

// New builds an API Shield instance with safe defaults.
func New(cfg Config) *Shield {
	s := &Shield{
		discovered: make(map[string]*discoveredRec),
	}
	s.UpdateConfig(cfg)
	return s
}

func normalizeConfig(cfg Config) Config {
	if len(cfg.APIPrefixes) == 0 {
		cfg.APIPrefixes = []string{"/api/", "/graphql", "/v1/", "/v2/"}
	}
	if len(cfg.GraphQLPaths) == 0 {
		cfg.GraphQLPaths = []string{"/graphql", "/api/graphql"}
	}
	if cfg.GraphQLMaxDepth <= 0 {
		cfg.GraphQLMaxDepth = 8
	}
	if cfg.GraphQLMaxAliases <= 0 {
		cfg.GraphQLMaxAliases = 15
	}
	if cfg.GraphQLMaxFields <= 0 {
		cfg.GraphQLMaxFields = 80
	}
	if cfg.GraphQLMaxBatch <= 0 {
		cfg.GraphQLMaxBatch = 5
	}
	if len(cfg.JWTAllowedAlgs) == 0 {
		cfg.JWTAllowedAlgs = []string{"HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "EdDSA"}
	}
	if cfg.MaxJSONDepth <= 0 {
		cfg.MaxJSONDepth = 24
	}
	if cfg.MaxJSONKeys <= 0 {
		cfg.MaxJSONKeys = 500
	}
	return cfg
}

// UpdateConfig atomically swaps API Shield policy while preserving discovery inventory.
func (s *Shield) UpdateConfig(cfg Config) {
	s.mu.Lock()
	s.cfg = normalizeConfig(cfg)
	s.mu.Unlock()
}

// Config returns a copy of active API Shield config.
func (s *Shield) Config() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

// Enabled reports whether API Shield is turned on.
func (s *Shield) Enabled() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	en := s.cfg.Enabled
	s.mu.RUnlock()
	return en
}

// Inspect evaluates an HTTP request + buffered body against API Shield controls.
func (s *Shield) Inspect(req *http.Request, body []byte, now time.Time) (*Finding, bool) {
	if s == nil || req == nil {
		return nil, false
	}
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	if !cfg.Enabled {
		return nil, false
	}

	reqPath := req.URL.Path
	isGQL := isGraphQLRequest(reqPath, cfg.GraphQLPaths)
	isAPI := isGQL || isAPIPath(reqPath, cfg.APIPrefixes)
	authHdr := strings.TrimSpace(req.Header.Get("Authorization"))
	hasBearer := len(authHdr) > 7 && strings.EqualFold(authHdr[:7], "Bearer ")
	ct := strings.ToLower(req.Header.Get("Content-Type"))
	isJSON := strings.Contains(ct, "application/json") || strings.Contains(ct, "+json")

	if !isAPI && !hasBearer && !isJSON {
		return nil, false
	}

	var matchedDef *EndpointDef
	for i := range cfg.AllowedEndpoints {
		ep := &cfg.AllowedEndpoints[i]
		if matchesEndpoint(ep, req.Method, reqPath) {
			matchedDef = ep
			break
		}
	}

	// Shadow API & endpoint discovery
	if isAPI && (cfg.DiscoverShadowAPIs || len(cfg.AllowedEndpoints) > 0) {
		s.recordDiscovery(req.Method, reqPath, ct, hasBearer || req.Header.Get("Cookie") != "", matchedDef != nil, now)
	}

	s.mu.Lock()
	s.inspected++
	s.mu.Unlock()

	// 1. JWT security validation (alg:none, jku/x5u SSRF, kid traversal/SQLi, exp/nbf, HMAC signature)
	if cfg.JWTValidate && hasBearer {
		token := strings.TrimSpace(authHdr[7:])
		if f := validateJWT(token, cfg, now); f != nil {
			s.countHit("jwt", !cfg.ObserveOnly)
			return f, !cfg.ObserveOnly
		}
	}

	// 2. OpenAPI / REST Schema allowlist & Shadow-API enforcement
	if isAPI && len(cfg.AllowedEndpoints) > 0 {
		if matchedDef == nil {
			if cfg.StrictSchema {
				f := &Finding{
					RuleID:   "apishield/shadow_api",
					Category: "schema",
					Severity: "HIGH",
					Reason:   fmt.Sprintf("未在 OpenAPI 白名单中声明的影子 API 接口: %s %s", req.Method, reqPath),
					Status:   http.StatusForbidden,
				}
				s.countHit("schema", !cfg.ObserveOnly)
				return f, !cfg.ObserveOnly
			}
		} else {
			if matchedDef.RequireAuth && !hasBearer && req.Header.Get("Cookie") == "" {
				f := &Finding{
					RuleID:   "apishield/missing_auth",
					Category: "schema",
					Severity: "HIGH",
					Reason:   fmt.Sprintf("受保护 API 接口缺少认证凭据: %s %s", req.Method, reqPath),
					Status:   http.StatusUnauthorized,
				}
				s.countHit("schema", !cfg.ObserveOnly)
				return f, !cfg.ObserveOnly
			}
			if len(matchedDef.ContentType) > 0 && len(body) > 0 {
				okCT := false
				for _, want := range matchedDef.ContentType {
					if strings.Contains(ct, strings.ToLower(strings.TrimSpace(want))) {
						okCT = true
						break
					}
				}
				if !okCT {
					f := &Finding{
						RuleID:   "apishield/content_type_mismatch",
						Category: "schema",
						Severity: "MEDIUM",
						Reason:   fmt.Sprintf("API Content-Type 不符合接口契约: %s", ct),
						Status:   http.StatusUnsupportedMediaType,
					}
					s.countHit("schema", !cfg.ObserveOnly)
					return f, !cfg.ObserveOnly
				}
			}
		}
	}

	// 3. JSON complexity DoS guard (max nesting depth & max object keys)
	if isJSON && len(body) > 0 {
		if f := checkJSONComplexity(body, cfg.MaxJSONDepth, cfg.MaxJSONKeys); f != nil {
			s.countHit("schema", !cfg.ObserveOnly)
			return f, !cfg.ObserveOnly
		}
	}

	// 4. GraphQL deep security inspection
	if isGQL {
		if f := inspectGraphQL(req, body, cfg); f != nil {
			s.countHit("graphql", !cfg.ObserveOnly)
			return f, !cfg.ObserveOnly
		}
	}

	return nil, false
}

func (s *Shield) countHit(cat string, blocked bool) {
	s.mu.Lock()
	if blocked {
		s.blocked++
	}
	switch cat {
	case "graphql":
		s.gqlHits++
	case "jwt":
		s.jwtHits++
	case "schema":
		s.schemaHits++
	}
	s.mu.Unlock()
}

func (s *Shield) recordDiscovery(method, rawPath, ct string, hasAuth, documented bool, now time.Time) {
	tpl := normalizePathTemplate(rawPath)
	key := method + " " + tpl
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.discovered[key]
	if !ok {
		if len(s.discovered) >= maxDiscoveredEndpoints {
			return
		}
		rec = &discoveredRec{
			method:       method,
			pathTemplate: tpl,
			documented:   documented,
			ctypes:       make(map[string]struct{}),
		}
		s.discovered[key] = rec
	}
	rec.documented = documented
	rec.hits++
	rec.lastSeen = now
	if hasAuth {
		rec.authSeen = true
	} else {
		rec.unauthSeen = true
	}
	if ct != "" {
		if semi := strings.IndexByte(ct, ';'); semi >= 0 {
			ct = strings.TrimSpace(ct[:semi])
		}
		if ct != "" && len(rec.ctypes) < 6 {
			rec.ctypes[ct] = struct{}{}
		}
	}
}

// Stats returns live API Shield metrics and discovered/shadow API inventory.
func (s *Shield) Stats() Stats {
	if s == nil {
		return Stats{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	hasDocs := len(s.cfg.AllowedEndpoints) > 0
	endpoints := make([]DiscoveredAPI, 0, len(s.discovered))
	shadowCnt := 0
	for _, rec := range s.discovered {
		cts := make([]string, 0, len(rec.ctypes))
		for k := range rec.ctypes {
			cts = append(cts, k)
		}
		sort.Strings(cts)
		isShadow := hasDocs && !rec.documented
		if isShadow {
			shadowCnt++
		}
		endpoints = append(endpoints, DiscoveredAPI{
			Method:       rec.method,
			PathTemplate: rec.pathTemplate,
			Documented:   rec.documented,
			Shadow:       isShadow,
			AuthSeen:     rec.authSeen,
			UnauthSeen:   rec.unauthSeen,
			Hits:         rec.hits,
			LastSeen:     rec.lastSeen,
			ContentTypes: cts,
		})
	}
	sort.Slice(endpoints, func(i, j int) bool { return endpoints[i].Hits > endpoints[j].Hits })
	if len(endpoints) > 100 {
		endpoints = endpoints[:100]
	}
	return Stats{
		Enabled:         s.cfg.Enabled,
		Inspected:       s.inspected,
		Blocked:         s.blocked,
		GraphQLViolated: s.gqlHits,
		JWTViolated:     s.jwtHits,
		SchemaViolated:  s.schemaHits,
		DiscoveredCount: len(s.discovered),
		ShadowCount:     shadowCnt,
		Endpoints:       endpoints,
	}
}

func isAPIPath(p string, prefixes []string) bool {
	lp := strings.ToLower(p)
	for _, pref := range prefixes {
		pf := strings.ToLower(strings.TrimSpace(pref))
		if pf != "" && strings.HasPrefix(lp, pf) {
			return true
		}
	}
	return false
}

func isGraphQLRequest(p string, paths []string) bool {
	lp := strings.ToLower(strings.TrimSuffix(p, "/"))
	for _, gp := range paths {
		g := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(gp), "/"))
		if g != "" && (lp == g || strings.HasPrefix(lp, g+"/")) {
			return true
		}
	}
	return false
}

func matchesEndpoint(ep *EndpointDef, method, reqPath string) bool {
	m := strings.ToUpper(strings.TrimSpace(ep.Method))
	if m != "" && m != "*" && m != strings.ToUpper(method) {
		return false
	}
	pf := strings.TrimSpace(ep.PathPrefix)
	if pf == "" {
		return false
	}
	return reqPath == pf || strings.HasPrefix(reqPath, pf)
}

// normalizePathTemplate collapses numeric IDs and UUIDs into {id} for Shadow-API grouping.
func normalizePathTemplate(raw string) string {
	parts := strings.Split(raw, "/")
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		if isNumericSeg(seg) {
			parts[i] = "{id}"
		} else if isUUIDLike(seg) {
			parts[i] = "{uuid}"
		}
	}
	return strings.Join(parts, "/")
}

func isNumericSeg(s string) bool {
	if len(s) == 0 || len(s) > 20 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isUUIDLike(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// --- JWT Deep Validator ---

func validateJWT(token string, cfg Config, now time.Time) *Finding {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return &Finding{
			RuleID: "apishield/jwt_malformed", Category: "jwt", Severity: "HIGH",
			Reason: "JWT 格式非法（必须为三段 header.payload.signature）", Status: http.StatusUnauthorized,
		}
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return &Finding{
			RuleID: "apishield/jwt_bad_header", Category: "jwt", Severity: "HIGH",
			Reason: "JWT Header Base64URL 解码失败", Status: http.StatusUnauthorized,
		}
	}
	var hdr map[string]any
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return &Finding{
			RuleID: "apishield/jwt_bad_header_json", Category: "jwt", Severity: "HIGH",
			Reason: "JWT Header JSON 解析失败", Status: http.StatusUnauthorized,
		}
	}
	alg, _ := hdr["alg"].(string)
	if alg == "" || strings.EqualFold(alg, "none") {
		return &Finding{
			RuleID: "apishield/jwt_alg_none", Category: "jwt", Severity: "CRITICAL",
			Reason: "拦截 JWT alg=none 签名绕过攻击", Status: http.StatusForbidden,
		}
	}
	algAllowed := false
	for _, a := range cfg.JWTAllowedAlgs {
		if strings.EqualFold(strings.TrimSpace(a), alg) {
			algAllowed = true
			break
		}
	}
	if !algAllowed {
		return &Finding{
			RuleID: "apishield/jwt_alg_disallowed", Category: "jwt", Severity: "CRITICAL",
			Reason: fmt.Sprintf("JWT 签名算法 %q 不在允许清单中（防算法混淆攻击）", alg), Status: http.StatusForbidden,
		}
	}
	// Block SSRF via jku/x5u or embedded untrusted jwk
	for _, dangerKey := range []string{"jku", "x5u", "jwk"} {
		if _, exists := hdr[dangerKey]; exists {
			return &Finding{
				RuleID: "apishield/jwt_header_injection", Category: "jwt", Severity: "CRITICAL",
				Reason: fmt.Sprintf("拦截 JWT Header 高危外链/内嵌密钥字段 %q（防 SSRF/密钥注入）", dangerKey), Status: http.StatusForbidden,
			}
		}
	}
	// Block kid path traversal / SQLi / command injection
	if kid, ok := hdr["kid"].(string); ok && kid != "" {
		lk := strings.ToLower(kid)
		if strings.Contains(lk, "..") || strings.ContainsAny(lk, "'\"`;|\x00\\") || strings.Contains(lk, "/etc/") {
			return &Finding{
				RuleID: "apishield/jwt_kid_injection", Category: "jwt", Severity: "CRITICAL",
				Reason: "拦截 JWT kid 字段路径穿越或注入攻击", Status: http.StatusForbidden,
			}
		}
	}

	payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return &Finding{
			RuleID: "apishield/jwt_bad_payload", Category: "jwt", Severity: "HIGH",
			Reason: "JWT Payload 解码失败", Status: http.StatusUnauthorized,
		}
	}
	var claims map[string]any
	if err := json.Unmarshal(payBytes, &claims); err != nil {
		return &Finding{
			RuleID: "apishield/jwt_bad_payload_json", Category: "jwt", Severity: "HIGH",
			Reason: "JWT Payload JSON 解析失败", Status: http.StatusUnauthorized,
		}
	}
	nowUnix := float64(now.Unix())
	if exp, ok := claims["exp"].(float64); ok && nowUnix > exp+30 {
		return &Finding{
			RuleID: "apishield/jwt_expired", Category: "jwt", Severity: "MEDIUM",
			Reason: "JWT 令牌已过期", Status: http.StatusUnauthorized,
		}
	}
	if nbf, ok := claims["nbf"].(float64); ok && nowUnix+30 < nbf {
		return &Finding{
			RuleID: "apishield/jwt_not_yet_valid", Category: "jwt", Severity: "MEDIUM",
			Reason: "JWT 令牌尚未生效（nbf）", Status: http.StatusUnauthorized,
		}
	}
	if cfg.JWTRequiredIssuer != "" {
		iss, _ := claims["iss"].(string)
		if iss != cfg.JWTRequiredIssuer {
			return &Finding{
				RuleID: "apishield/jwt_issuer_mismatch", Category: "jwt", Severity: "HIGH",
				Reason: "JWT 签发者（iss）不匹配", Status: http.StatusForbidden,
			}
		}
	}
	if cfg.JWTRequiredAudience != "" {
		if !claimMatchesAudience(claims["aud"], cfg.JWTRequiredAudience) {
			return &Finding{
				RuleID: "apishield/jwt_audience_mismatch", Category: "jwt", Severity: "HIGH",
				Reason: "JWT 受众（aud）不匹配", Status: http.StatusForbidden,
			}
		}
	}

	// Optional cryptographic HMAC signature verification
	if cfg.JWTHMACSecret != "" && strings.HasPrefix(strings.ToUpper(alg), "HS") {
		var hFn func() hash.Hash
		switch strings.ToUpper(alg) {
		case "HS256":
			hFn = sha256.New
		case "HS384":
			hFn = sha512.New384
		case "HS512":
			hFn = sha512.New
		default:
			return &Finding{
				RuleID: "apishield/jwt_alg_unsupported", Category: "jwt", Severity: "HIGH",
				Reason: "不支持的 JWT HMAC 算法: " + alg, Status: http.StatusForbidden,
			}
		}
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			return &Finding{
				RuleID: "apishield/jwt_bad_sig", Category: "jwt", Severity: "CRITICAL",
				Reason: "JWT 签名解码失败", Status: http.StatusUnauthorized,
			}
		}
		mac := hmac.New(hFn, []byte(cfg.JWTHMACSecret))
		mac.Write([]byte(parts[0]))
		mac.Write([]byte("."))
		mac.Write([]byte(parts[1]))
		if !hmac.Equal(sig, mac.Sum(nil)) {
			return &Finding{
				RuleID: "apishield/jwt_invalid_sig", Category: "jwt", Severity: "CRITICAL",
				Reason: "JWT 签名验签失败（疑似伪造令牌）", Status: http.StatusUnauthorized,
			}
		}
	}
	return nil
}

func claimMatchesAudience(raw any, want string) bool {
	switch v := raw.(type) {
	case string:
		return v == want
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

// --- JSON Complexity DoS Guard ---

func checkJSONComplexity(body []byte, maxDepth, maxKeys int) *Finding {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return nil
	}
	depth := 0
	keys := 0
	inStr := false
	escaped := false
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if inStr {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{', '[':
			depth++
			if depth > maxDepth {
				return &Finding{
					RuleID: "apishield/json_depth_exceeded", Category: "json_dos", Severity: "HIGH",
					Reason: fmt.Sprintf("JSON 嵌套深度超过安全上限（>%d，防深层解析 DoS）", maxDepth), Status: http.StatusBadRequest,
				}
			}
		case '}', ']':
			if depth > 0 {
				depth--
			}
		case ':':
			keys++
			if keys > maxKeys {
				return &Finding{
					RuleID: "apishield/json_keys_exceeded", Category: "json_dos", Severity: "HIGH",
					Reason: fmt.Sprintf("JSON 键数量超过安全上限（>%d，防大对象解析 DoS）", maxKeys), Status: http.StatusBadRequest,
				}
			}
		}
	}
	return nil
}

// --- GraphQL Security Analyzer ---

type gqlPayload struct {
	Query string `json:"query"`
}

func inspectGraphQL(req *http.Request, body []byte, cfg Config) *Finding {
	var queries []string
	if q := strings.TrimSpace(req.URL.Query().Get("query")); q != "" {
		queries = append(queries, q)
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 {
		switch trimmed[0] {
		case '[':
			var batch []gqlPayload
			if err := json.Unmarshal(trimmed, &batch); err == nil {
				if len(batch) > cfg.GraphQLMaxBatch {
					return &Finding{
						RuleID: "apishield/graphql_batch_limit", Category: "graphql", Severity: "HIGH",
						Reason: fmt.Sprintf("GraphQL 批量查询数量（%d）超过安全上限（%d）", len(batch), cfg.GraphQLMaxBatch),
						Status: http.StatusTooManyRequests,
					}
				}
				for _, item := range batch {
					if strings.TrimSpace(item.Query) != "" {
						queries = append(queries, item.Query)
					}
				}
			}
		case '{':
			var single gqlPayload
			if err := json.Unmarshal(trimmed, &single); err == nil && strings.TrimSpace(single.Query) != "" {
				queries = append(queries, single.Query)
			}
		default:
			if strings.Contains(strings.ToLower(req.Header.Get("Content-Type")), "application/graphql") {
				queries = append(queries, string(trimmed))
			}
		}
	}

	for _, q := range queries {
		if f := analyzeGraphQLQuery(q, cfg); f != nil {
			return f
		}
	}
	return nil
}

func analyzeGraphQLQuery(q string, cfg Config) *Finding {
	// Strip comments (#...\n) and string literals so tokens inside strings don't false-positive.
	var (
		depth       int
		maxDepth    int
		aliases     int
		fields      int
		directives  int
		inStr       bool
		inComment   bool
		escaped     bool
		parenDepth  int
		prevWord    string
		curWord     strings.Builder
	)

	flushWord := func(nextChar byte) {
		if curWord.Len() == 0 {
			return
		}
		w := curWord.String()
		curWord.Reset()
		lw := strings.ToLower(w)
		if cfg.GraphQLBlockIntrospect && (lw == "__schema" || lw == "__type") {
			prevWord = "__introspect__"
			return
		}
		if parenDepth == 0 && depth > 0 {
			if nextChar == ':' {
				aliases++
			} else if lw != "query" && lw != "mutation" && lw != "subscription" && lw != "fragment" && lw != "on" {
				fields++
			}
		}
		prevWord = lw
	}

	for i := 0; i < len(q); i++ {
		c := q[i]
		if inComment {
			if c == '\n' {
				inComment = false
			}
			continue
		}
		if inStr {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inStr = false
			}
			continue
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' {
			curWord.WriteByte(c)
			continue
		}
		// Skip spaces before checking ':' for alias detection
		peek := c
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			for j := i + 1; j < len(q); j++ {
				if q[j] != ' ' && q[j] != '\t' && q[j] != '\r' && q[j] != '\n' {
					peek = q[j]
					break
				}
			}
		}
		flushWord(peek)
		if prevWord == "__introspect__" {
			return &Finding{
				RuleID: "apishield/graphql_introspection", Category: "graphql", Severity: "HIGH",
				Reason: "生产环境禁止 GraphQL 内省查询（__schema / __type）", Status: http.StatusForbidden,
			}
		}
		switch c {
		case '#':
			inComment = true
		case '"':
			inStr = true
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case '@':
			directives++
			if directives > 20 {
				return &Finding{
					RuleID: "apishield/graphql_directive_overload", Category: "graphql", Severity: "HIGH",
					Reason: "GraphQL 指令数量异常（防指令重载 DoS）", Status: http.StatusBadRequest,
				}
			}
		case '{':
			if parenDepth == 0 {
				depth++
				if depth > maxDepth {
					maxDepth = depth
				}
				if maxDepth > cfg.GraphQLMaxDepth {
					return &Finding{
						RuleID: "apishield/graphql_depth_limit", Category: "graphql", Severity: "HIGH",
						Reason: fmt.Sprintf("GraphQL 查询嵌套深度（%d）超过上限（%d）", maxDepth, cfg.GraphQLMaxDepth),
						Status: http.StatusBadRequest,
					}
				}
			}
		case '}':
			if parenDepth == 0 && depth > 0 {
				depth--
			}
		}
	}
	flushWord(0)
	if prevWord == "__introspect__" {
		return &Finding{
			RuleID: "apishield/graphql_introspection", Category: "graphql", Severity: "HIGH",
			Reason: "生产环境禁止 GraphQL 内省查询（__schema / __type）", Status: http.StatusForbidden,
		}
	}
	if aliases > cfg.GraphQLMaxAliases {
		return &Finding{
			RuleID: "apishield/graphql_alias_limit", Category: "graphql", Severity: "HIGH",
			Reason: fmt.Sprintf("GraphQL 别名数量（%d）超过上限（%d，防别名爆破）", aliases, cfg.GraphQLMaxAliases),
			Status: http.StatusTooManyRequests,
		}
	}
	if fields > cfg.GraphQLMaxFields {
		return &Finding{
			RuleID: "apishield/graphql_field_limit", Category: "graphql", Severity: "HIGH",
			Reason: fmt.Sprintf("GraphQL 字段总数（%d）超过复杂度上限（%d）", fields, cfg.GraphQLMaxFields),
			Status: http.StatusBadRequest,
		}
	}
	return nil
}
