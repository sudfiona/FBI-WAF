package admin

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"fbiwaf/internal/acme"
	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
)

type acmeRuntime interface {
	ACMEManager() *acme.Manager
}

func (s *Server) acmeMgr() *acme.Manager {
	if rt, ok := s.rt.(acmeRuntime); ok {
		return rt.ACMEManager()
	}
	return nil
}

func (s *Server) applyACMECertToTargets(domain, certPath, keyPath string, applyToConsole bool) {
	cfg := s.rt.Config()
	if applyToConsole {
		cPath, kPath, configured := s.resolveConsoleCertPaths(cfg)
		if certPEM, errC := os.ReadFile(certPath); errC == nil {
			if keyPEM, errK := os.ReadFile(keyPath); errK == nil {
				if _, err := writeCertAndKeyAtomically(cPath, kPath, certPEM, keyPEM); err == nil && !configured {
					_ = s.mutate(func(c *config.Config) error {
						c.Admin.TLSCertFile = cPath
						c.Admin.TLSKeyFile = kPath
						return nil
					})
				}
			}
		}
	}
	// Also bind certificate to any site whose domains include this domain.
	_ = s.mutate(func(c *config.Config) error {
		changed := false
		for i := range c.Sites {
			for _, d := range c.Sites[i].Domains {
				if strings.EqualFold(strings.TrimSpace(d), domain) {
					c.Sites[i].SSL.CertFile = certPath
					c.Sites[i].SSL.KeyFile = keyPath
					changed = true
				}
			}
		}
		if !changed {
			return nil
		}
		return nil
	})
}

// v1CertsACME handles GET/DELETE /api/v1/certs/acme.
func (s *Server) v1CertsACME(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET", "DELETE") {
		return
	}
	mgr := s.acmeMgr()
	if mgr == nil {
		v1Error(w, 501, "ACME runtime unavailable")
		return
	}
	if r.Method == "GET" {
		items := mgr.List()
		if items == nil {
			items = []acme.ManagedCert{}
		}
		v1JSON(w, 200, "ok", map[string]any{
			"total": len(items),
			"items": items,
		})
		return
	}
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	if domain == "" {
		v1Error(w, 400, "domain query parameter is required")
		return
	}
	if !mgr.Delete(domain) {
		v1Error(w, 404, "certificate record not found")
		return
	}
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "ACME_CERT_DELETE", Msg: "domain=" + domain})
	}
	v1JSON(w, 200, "ok", map[string]any{"deleted": domain})
}

// v1CertsACMEObtain handles POST /api/v1/certs/acme/obtain (one-click Let's Encrypt HTTP-01 issuance).
func (s *Server) v1CertsACMEObtain(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "POST") {
		return
	}
	mgr := s.acmeMgr()
	if mgr == nil {
		v1Error(w, 501, "ACME runtime unavailable")
		return
	}
	var in acme.ObtainRequest
	if !v1Decode(w, r, &in) {
		return
	}
	mgr.SetOnCertIssued(s.applyACMECertToTargets)
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	mc, err := mgr.Obtain(ctx, in)
	if err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{
			Kind:   "management",
			Action: "ACME_CERT_OBTAIN",
			Msg:    fmt.Sprintf("domain=%s staging=%v auto_renew=%v console=%v", mc.Domain, in.Staging, mc.AutoRenew, mc.ApplyToConsole),
		})
	}
	v1JSON(w, 200, "HTTPS 证书申请成功并已自动安装", mc)
}

// v1CertsACMERenew handles POST /api/v1/certs/acme/renew.
func (s *Server) v1CertsACMERenew(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "POST") {
		return
	}
	mgr := s.acmeMgr()
	if mgr == nil {
		v1Error(w, 501, "ACME runtime unavailable")
		return
	}
	var in struct {
		Domain string `json:"domain"`
		All    bool   `json:"all"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	mgr.SetOnCertIssued(s.applyACMECertToTargets)
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	if in.All {
		n := mgr.CheckAndRenewAll(ctx)
		v1JSON(w, 200, "ok", map[string]any{"renewed": n})
		return
	}
	if strings.TrimSpace(in.Domain) == "" {
		v1Error(w, 400, "domain or all=true is required")
		return
	}
	mc, err := mgr.Renew(ctx, in.Domain)
	if err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "ACME_CERT_RENEW", Msg: "domain=" + mc.Domain})
	}
	v1JSON(w, 200, "HTTPS 证书续签成功", mc)
}

// v1CertsUpload handles POST /api/v1/certs/upload (upload existing PEM certificate & key into unified store).
func (s *Server) v1CertsUpload(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "POST") {
		return
	}
	mgr := s.acmeMgr()
	if mgr == nil {
		v1Error(w, 501, "certificate manager unavailable")
		return
	}
	var in struct {
		CertPEM        string `json:"cert_pem"`
		KeyPEM         string `json:"key_pem"`
		ApplyToConsole bool   `json:"apply_to_console"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if strings.TrimSpace(in.CertPEM) == "" || strings.TrimSpace(in.KeyPEM) == "" {
		v1Error(w, 400, "请填写完整的证书 PEM 与私钥 PEM")
		return
	}
	mgr.SetOnCertIssued(s.applyACMECertToTargets)
	mc, err := mgr.ImportManual([]byte(strings.TrimSpace(in.CertPEM)+"\n"), []byte(strings.TrimSpace(in.KeyPEM)+"\n"), in.ApplyToConsole)
	if err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{
			Kind:   "management",
			Action: "CERT_UPLOAD",
			Msg:    fmt.Sprintf("domain=%s console=%v", mc.Domain, in.ApplyToConsole),
		})
	}
	v1JSON(w, 200, "证书上传成功", mc)
}

// v1CertsApplyConsole handles POST /api/v1/certs/apply-console.
func (s *Server) v1CertsApplyConsole(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "POST") {
		return
	}
	mgr := s.acmeMgr()
	if mgr == nil {
		v1Error(w, 501, "certificate manager unavailable")
		return
	}
	var in struct {
		Domain string `json:"domain"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if strings.TrimSpace(in.Domain) == "" {
		v1Error(w, 400, "domain is required")
		return
	}
	mgr.SetOnCertIssued(s.applyACMECertToTargets)
	mc, err := mgr.MarkApplyToConsole(in.Domain)
	if err != nil {
		v1Error(w, 404, err.Error())
		return
	}
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "CERT_APPLY_CONSOLE", Msg: "domain=" + mc.Domain})
	}
	v1JSON(w, 200, "已设为控制台 HTTPS 证书（2 秒内热加载生效）", mc)
}

// v1CertsDownload handles GET /api/v1/certs/download?domain=... (public certificate PEM only; private key is never exported).
func (s *Server) v1CertsDownload(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET") {
		return
	}
	mgr := s.acmeMgr()
	if mgr == nil {
		v1Error(w, 501, "certificate manager unavailable")
		return
	}
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	if domain == "" {
		v1Error(w, 400, "domain query parameter is required")
		return
	}
	raw, err := mgr.ReadCertPEM(domain)
	if err != nil {
		v1Error(w, 404, err.Error())
		return
	}
	safe := strings.NewReplacer("*", "wildcard", "/", "_", "\\", "_", "\"", "", "\r", "", "\n", "").Replace(domain)
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", safe+".fullchain.pem"))
	w.WriteHeader(200)
	_, _ = w.Write(raw)
}
