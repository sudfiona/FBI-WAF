package rpc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"fbiwaf/internal/fusion"
	wafpb "fbiwaf/internal/pb"
	"fbiwaf/internal/site"
	"fbiwaf/internal/tx"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/reflection"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type Config struct {
	Address, CertFile, KeyFile, ClientCAFile string
	AllowedSPIFFEIDs                         []string
	PolicyPollInterval                       time.Duration
}

type Server struct {
	wafpb.UnimplementedWafSchedulerServiceServer
	wafpb.UnimplementedSemanticEngineServiceServer
	wafpb.UnimplementedRuleEngineServiceServer
	wafpb.UnimplementedRaspReportServiceServer
	wafpb.UnimplementedHIPSReportServiceServer
	wafpb.UnimplementedResponseScanServiceServer
	wafpb.UnimplementedPolicySyncServiceServer
	runtime *site.Runtime
	allowed []string
}

func NewServer(rt *site.Runtime, allowed []string) *Server {
	return &Server{runtime: rt, allowed: append([]string(nil), allowed...)}
}
func (s *Server) DetectHTTP(ctx context.Context, in *wafpb.HTTPContext) (*wafpb.FinalVerdict, error) {
	if in == nil || strings.TrimSpace(in.SiteId) == "" {
		return nil, statusInvalid("site_id is required")
	}
	if len(in.RawBody) > 8<<20 {
		return nil, statusInvalid("raw_body exceeds 8 MiB")
	}
	if err := validateHTTP(in); err != nil {
		return nil, err
	}
	if err := s.requireConfiguredSite(in.SiteId); err != nil {
		return nil, err
	}
	return toFinal(s.runtime.DetectFusion(ctx, fromHTTP(in))), nil
}
func (s *Server) Predict(ctx context.Context, in *wafpb.HTTPContext) (*wafpb.ModuleDetectResult, error) {
	if in == nil {
		return nil, statusInvalid("context is required")
	}
	if strings.TrimSpace(in.SiteId) == "" {
		return nil, statusInvalid("site_id is required")
	}
	if len(in.RawBody) > 8<<20 {
		return nil, statusInvalid("raw_body exceeds 8 MiB")
	}
	if err := validateHTTP(in); err != nil {
		return nil, err
	}
	if err := s.requireConfiguredSite(in.SiteId); err != nil {
		return nil, err
	}
	res, diag := s.runtime.Fusion().RunModule(ctx, fusion.ModuleSemanticEngine, fromHTTP(in), s.runtime.FusionPolicy(in.SiteId))
	if diag != "" {
		res.Diagnostics = append(res.Diagnostics, diag)
	}
	return toModuleResult(res), nil
}
func (s *Server) MatchRules(ctx context.Context, in *wafpb.HTTPContext) (*wafpb.ModuleDetectResult, error) {
	if in == nil {
		return nil, statusInvalid("context is required")
	}
	if strings.TrimSpace(in.SiteId) == "" {
		return nil, statusInvalid("site_id is required")
	}
	if len(in.RawBody) > 8<<20 {
		return nil, statusInvalid("raw_body exceeds 8 MiB")
	}
	if err := validateHTTP(in); err != nil {
		return nil, err
	}
	if err := s.requireConfiguredSite(in.SiteId); err != nil {
		return nil, err
	}
	h := fromHTTP(in)
	if h.TraceID == "" {
		h.TraceID = tx.NewID()
	}
	r := s.runtime.MatchRulesFusion(h)
	return toModuleResult(r), nil
}
func (s *Server) SendRASPEvent(ctx context.Context, in *wafpb.RASPEvent) (*wafpb.ReportAck, error) {
	if in == nil {
		return nil, statusInvalid("event is required")
	}
	siteID, probeID, err := s.eventIdentity(ctx, in.SiteId, in.ProbeId)
	if err != nil {
		return nil, err
	}
	e := fusion.Event{EventID: in.EventId, ProbeID: probeID, Runtime: in.Runtime, TraceID: in.TraceId, SiteID: siteID, ClientIP: in.ClientIp, Source: fusion.ModuleRASP, RiskLevel: fusion.RiskLevel(in.RiskLevel), HookType: in.HookType, Statement: in.Statement, StackTrace: in.StackTrace, IsMirrorTraffic: in.IsMirrorTraffic || s.runtime.FusionPolicy(siteID).ObserveOnly, ActionBlocked: in.ActionBlocked}
	if err := validateEvent(&e, in.AppPid, in.OccurredAt, proto.Size(in)); err != nil {
		return nil, err
	}
	out := s.runtime.Fusion().ReportIngressEvent(e)
	if !out.Accepted {
		return nil, statusInvalid(out.Reason)
	}
	return &wafpb.ReportAck{Ok: true, Msg: out.Reason, EventId: in.EventId}, nil
}
func (s *Server) SendHIPSEvent(ctx context.Context, in *wafpb.HIPSEvent) (*wafpb.ReportAck, error) {
	if in == nil {
		return nil, statusInvalid("event is required")
	}
	siteID, probeID, err := s.eventIdentity(ctx, in.SiteId, in.ProbeId)
	if err != nil {
		return nil, err
	}
	e := fusion.Event{EventID: in.EventId, ProbeID: probeID, ProcessName: in.ProcessName, TraceID: in.TraceId, SiteID: siteID, ClientIP: in.ClientIp, Source: fusion.ModuleHIPS, RiskLevel: fusion.RiskLevel(in.RiskLevel), EventType: in.EventType, Path: in.Path, IsMirrorTraffic: in.IsMirrorTraffic || s.runtime.FusionPolicy(siteID).ObserveOnly}
	if err := validateEvent(&e, in.Pid, in.OccurredAt, proto.Size(in)); err != nil {
		return nil, err
	}
	out := s.runtime.Fusion().ReportIngressEvent(e)
	if !out.Accepted {
		return nil, statusInvalid(out.Reason)
	}
	return &wafpb.ReportAck{Ok: true, Msg: out.Reason, EventId: in.EventId}, nil
}
func (s *Server) ScanResponse(_ context.Context, in *wafpb.HTTPResponseContext) (*wafpb.ResponseScanResult, error) {
	if in == nil {
		return nil, statusInvalid("response is required")
	}
	if strings.TrimSpace(in.SiteId) == "" {
		return nil, statusInvalid("site_id is required")
	}
	if len(in.Body) > 8<<20 {
		return nil, statusInvalid("response body exceeds 8 MiB")
	}
	if err := s.requireConfiguredSite(in.SiteId); err != nil {
		return nil, err
	}
	r := fusion.ScanResponse(fusion.HTTPResponseContext{TraceID: in.TraceId, SiteID: in.SiteId, StatusCode: int(in.StatusCode), Headers: in.Headers, Body: in.Body, EnableMaskSensitive: in.EnableMaskSensitive})
	out := &wafpb.ResponseScanResult{TraceId: r.TraceID, Verdict: wafpb.Verdict(r.Verdict), MaskedBody: r.MaskedBody}
	for _, e := range r.Evidences {
		out.Evidences = append(out.Evidences, toEvidence(e))
	}
	return out, nil
}

// Certificate scope proves identity, not configuration membership. Sites returns
// a protected snapshot; do not cache it or hold runtime locks across detection.
// A request admitted just before a concurrent removal may finish in flight.
func (s *Server) requireConfiguredSite(siteID string) error {
	for _, configured := range s.runtime.Sites() {
		if configured.Cfg.ID == siteID {
			return nil
		}
	}
	return status.Error(codes.NotFound, "site is not configured")
}

func (s *Server) GetSitePolicy(ctx context.Context, in *wafpb.GetSitePolicyReq) (*wafpb.SitePolicySnapshot, error) {
	if in == nil {
		return nil, statusInvalid("request is required")
	}
	if err := s.authorizeRPC(ctx, in); err != nil {
		return nil, err
	}
	p, revision, err := s.runtime.FusionPolicySnapshot(in.SiteId)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "policy publication unavailable")
	}
	if err := requirePolicySchema(p, in.SupportedSchemaVersion); err != nil {
		return nil, err
	}
	return toPolicy(p, in.SiteId, fmt.Sprint(revision)), nil
}
func (s *Server) WatchPolicyChange(in *wafpb.WatchPolicyReq, stream grpc.ServerStreamingServer[wafpb.SitePolicySnapshot]) error {
	if in == nil {
		return statusInvalid("request is required")
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	sent := map[string]uint64{}
	lastSent := map[string]time.Time{}
	u, err := s.authorizeProbe(stream.Context(), "")
	if err != nil {
		return err
	}
	siteID := in.SiteId
	if siteID == "" {
		siteID = uriSite(u)
	}
	if siteID != uriSite(u) {
		return statusPermission("probe certificate is not scoped to requested site")
	}
	for {
		ids := []string{siteID}
		for _, id := range ids {
			p, rev, err := s.runtime.FusionPolicySnapshot(id)
			if err != nil {
				return status.Error(codes.Unavailable, "policy publication unavailable")
			}
			if err := requirePolicySchema(p, in.SupportedSchemaVersion); err != nil {
				return err
			}
			if rev != sent[id] || time.Since(lastSent[id]) >= 30*time.Second {
				if err := stream.Send(toPolicy(p, id, fmt.Sprint(rev))); err != nil {
					return err
				}
				sent[id] = rev
				lastSent[id] = time.Now()
			}
		}
		select {
		case <-stream.Context().Done():
			return stream.Context().Err()
		case <-ticker.C:
		}
	}
}

func requirePolicySchema(p fusion.Policy, supported uint32) error {
	if supported > PolicySchemaVersion || p.DecisionProfile == fusion.DecisionProfileNormalizedV1 && supported != PolicySchemaVersion {
		return status.Errorf(codes.FailedPrecondition, "policy requires supported_schema_version %d for normalized-v1; peer advertised %d", PolicySchemaVersion, supported)
	}
	return nil
}

func (s *Server) authorizeProbe(ctx context.Context, probeID string) (*url.URL, error) {
	p, ok := peer.FromContext(ctx)
	if !ok || p.AuthInfo == nil {
		return nil, statusUnauthenticated("mTLS client certificate required")
	}
	ti, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(ti.State.PeerCertificates) == 0 {
		return nil, statusUnauthenticated("mTLS client certificate required")
	}
	cert := ti.State.PeerCertificates[0]
	matched := false
	for _, u := range cert.URIs {
		for _, a := range s.allowed {
			if u.String() == a || (strings.HasSuffix(a, "/*") && strings.HasPrefix(u.String(), strings.TrimSuffix(a, "*"))) {
				matched = true
			}
		}
	}
	if !matched {
		return nil, statusPermission("SPIFFE identity is not allowed")
	}
	if len(cert.URIs) != 1 || cert.URIs[0].Scheme != "spiffe" || cert.URIs[0].Host != "fbiwaf" {
		return nil, statusPermission("client certificate requires one canonical SPIFFE URI")
	}
	u := cert.URIs[0]
	if _, err := url.Parse(u.String()); err != nil {
		return nil, statusPermission("invalid SPIFFE identity")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" {
		return nil, statusPermission("noncanonical SPIFFE URI")
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) != 4 || parts[0] != "site" || parts[1] == "" || parts[2] != "probe" || parts[3] == "" {
		return nil, statusPermission("SPIFFE URI must be spiffe://fbiwaf/site/{site}/probe/{id}")
	}
	if !identityPart.MatchString(parts[1]) || !identityPart.MatchString(parts[3]) || u.String() != "spiffe://fbiwaf/site/"+parts[1]+"/probe/"+parts[3] {
		return nil, statusPermission("noncanonical SPIFFE identity")
	}
	if probeID != "" && probeID != parts[3] {
		return nil, statusPermission("probe_id does not match certificate identity")
	}
	return u, nil
}

func (s *Server) authUnary(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
	if err := s.authorizeRPC(ctx, req); err != nil {
		return nil, err
	}
	return handler(ctx, req)
}
func (s *Server) authStream(srv interface{}, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	if err := s.authorizeRPC(ss.Context(), nil); err != nil {
		return err
	}
	return handler(srv, ss)
}
func (s *Server) authorizeRPC(ctx context.Context, req interface{}) error {
	var probeID, siteID string
	switch v := req.(type) {
	case *wafpb.RASPEvent:
		probeID, siteID = v.ProbeId, v.SiteId
	case *wafpb.HIPSEvent:
		probeID, siteID = v.ProbeId, v.SiteId
	case *wafpb.HTTPContext:
		siteID = v.SiteId
	case *wafpb.HTTPResponseContext:
		siteID = v.SiteId
	case *wafpb.GetSitePolicyReq:
		siteID = v.SiteId
	}
	u, err := s.authorizeProbe(ctx, probeID)
	if err != nil {
		return err
	}
	if siteID != "" && uriSite(u) != "" && siteID != uriSite(u) {
		return statusPermission("probe certificate is not scoped to requested site")
	}
	if req != nil && siteID == "" {
		return statusInvalid("site_id is required")
	}
	return nil
}
func uriSite(u *url.URL) string {
	if u == nil {
		return ""
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) == 4 && parts[0] == "site" && parts[2] == "probe" {
		return parts[1]
	}
	return ""
}

var identityPart = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func NewGRPCServer(rt *site.Runtime, cfg Config) (*grpc.Server, error) {
	if cfg.CertFile == "" || cfg.KeyFile == "" || cfg.ClientCAFile == "" {
		return nil, fmt.Errorf("gRPC requires server cert, key and client CA")
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	pem, err := os.ReadFile(cfg.ClientCAFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("client CA file contains no valid certificates")
	}
	tc := &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
	impl := NewServer(rt, cfg.AllowedSPIFFEIDs)
	g := grpc.NewServer(grpc.Creds(credentials.NewTLS(tc)), grpc.MaxRecvMsgSize(9<<20), grpc.MaxSendMsgSize(9<<20), grpc.UnaryInterceptor(impl.authUnary), grpc.StreamInterceptor(impl.authStream))
	wafpb.RegisterWafSchedulerServiceServer(g, impl)
	wafpb.RegisterSemanticEngineServiceServer(g, impl)
	wafpb.RegisterRuleEngineServiceServer(g, impl)
	wafpb.RegisterRaspReportServiceServer(g, impl)
	wafpb.RegisterHIPSReportServiceServer(g, impl)
	wafpb.RegisterResponseScanServiceServer(g, impl)
	wafpb.RegisterPolicySyncServiceServer(g, impl)
	reflection.Register(g)
	return g, nil
}
func Serve(l net.Listener, rt *site.Runtime, cfg Config) error {
	g, e := NewGRPCServer(rt, cfg)
	if e != nil {
		return e
	}
	return g.Serve(l)
}
func statusInvalid(m string) error         { return status.Error(codes.InvalidArgument, m) }
func statusUnauthenticated(m string) error { return status.Error(codes.Unauthenticated, m) }
func statusPermission(m string) error      { return status.Error(codes.PermissionDenied, m) }

// Event identity is server-owned even when legacy payloads omit probe_id.
// Keep the site_id requirement shared with the RPC interceptor, and also
// enforce it here so direct handler calls have the same identity contract.
func (s *Server) eventIdentity(ctx context.Context, siteID, probeID string) (string, string, error) {
	u, err := s.authorizeProbe(ctx, probeID)
	if err != nil {
		return "", "", err
	}
	if siteID == "" {
		return "", "", statusInvalid("site_id is required")
	}
	if siteID != uriSite(u) {
		return "", "", statusPermission("probe certificate is not scoped to requested site")
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	return parts[1], parts[3], nil // authorizeProbe guarantees the canonical URI shape
}

func validateEvent(e *fusion.Event, rawPID string, occurredAt int64, wireSize int) error {
	if wireSize > 1<<20 {
		return statusInvalid("event exceeds 1 MiB")
	}
	if len(e.TraceID) == 0 || len(e.TraceID) > 128 || len(e.EventID) > 64 || len(e.Statement) > 65536 || len(e.StackTrace) > 65536 || len(e.Path) > 4096 || len(e.Runtime) > 32 || len(e.ProcessName) > 256 || len(e.HookType) > 128 || len(e.EventType) > 128 || e.RiskLevel < fusion.RiskInfo || e.RiskLevel > fusion.RiskCritical {
		return statusInvalid("invalid event fields or risk_level")
	}
	if e.Source == fusion.ModuleRASP && strings.TrimSpace(e.HookType) == "" || e.Source == fusion.ModuleHIPS && strings.TrimSpace(e.EventType) == "" {
		return statusInvalid("event hook_type or event_type is required")
	}
	if len(rawPID) > 32 {
		return statusInvalid("invalid event PID")
	}
	if rawPID != "" {
		for _, digit := range rawPID {
			if digit < '0' || digit > '9' {
				return statusInvalid("invalid event PID")
			}
		}
		pid, err := strconv.Atoi(rawPID)
		if err != nil {
			return statusInvalid("invalid event PID")
		}
		e.AppPID = pid
	}
	if e.ClientIP == "" {
		e.IsMirrorTraffic = true
	} else {
		ip, err := netip.ParseAddr(e.ClientIP)
		if err != nil || ip.Zone() != "" {
			return statusInvalid("client_ip must be an unscoped IP address")
		}
		e.ClientIP = ip.Unmap().String()
	}
	// Zero remains the legacy omitted timestamp; reject negatives before any
	// conversion so they cannot turn into a zero time and bypass replay checks.
	now := time.Now()
	if occurredAt < 0 || occurredAt != 0 && (occurredAt < now.Add(-time.Hour).Unix() || occurredAt > now.Add(5*time.Minute).Unix()) {
		return statusInvalid("event outside retry horizon")
	}
	if occurredAt != 0 {
		e.OccurredAt = time.Unix(occurredAt, 0)
	}
	return nil
}

func validateHTTP(in *wafpb.HTTPContext) error {
	if len(in.TraceId) > 128 || len(in.UserAgent) > 16<<10 || in.Session != nil && (len(in.Session.SessionId) > 1024 || len(in.Session.Fingerprint) > 1024) {
		return statusInvalid("HTTP context identity field exceeds limit")
	}
	if len(in.Uri) > 16<<10 || len(in.RawPath) > 16<<10 || len(in.Method) > 32 {
		return statusInvalid("HTTP context field exceeds limit")
	}
	if len(in.Headers) > 128 || len(in.DecodedParams) > 512 || len(in.Cookies) > 128 {
		return statusInvalid("HTTP context map exceeds entry limit")
	}
	seenHeaders := make(map[string]bool, len(in.Headers))
	for k, v := range in.Headers {
		if len(k) > 256 || len(v) > 16<<10 {
			return statusInvalid("HTTP header exceeds limit")
		}
		canonical := textproto.CanonicalMIMEHeaderKey(k)
		if !validHeaderName(k) || seenHeaders[canonical] {
			return statusInvalid("invalid or ambiguous HTTP header name")
		}
		seenHeaders[canonical] = true
		for i := 0; i < len(v); i++ {
			if v[i] < 32 && v[i] != '\t' || v[i] == 127 {
				return statusInvalid("invalid HTTP header value")
			}
		}
	}
	for k, v := range in.DecodedParams {
		if len(k) > 1024 || len(v) > 16<<10 {
			return statusInvalid("decoded parameter exceeds limit")
		}
	}
	for k, v := range in.Cookies {
		if len(k) > 1024 || len(v) > 16<<10 {
			return statusInvalid("HTTP cookie exceeds limit")
		}
		if err := (&http.Cookie{Name: k, Value: v}).Valid(); err != nil {
			return statusInvalid("invalid structured HTTP cookie")
		}
	}
	// A map cannot represent duplicate cookie names. If both representations
	// are supplied, require the complete parsed header to agree, rather than
	// allowing different detectors to inspect different cookie values.
	if len(in.Cookies) > 0 {
		for name, value := range in.Headers {
			if !strings.EqualFold(name, "Cookie") {
				continue
			}
			cookies, err := http.ParseCookie(value)
			if err != nil || len(cookies) != len(in.Cookies) {
				return statusInvalid("conflicting HTTP cookie representations")
			}
			seen := make(map[string]bool, len(cookies))
			for _, cookie := range cookies {
				want, ok := in.Cookies[cookie.Name]
				if !ok || seen[cookie.Name] || want != cookie.Value {
					return statusInvalid("conflicting HTTP cookie representations")
				}
				seen[cookie.Name] = true
			}
		}
	}
	return nil
}

func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			continue
		}
		return false
	}
	return true
}
