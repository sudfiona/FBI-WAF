package admin

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
)

type consoleCertInfo struct {
	Configured        bool     `json:"configured"`
	CertFile          string   `json:"cert_file"`
	KeyFile           string   `json:"key_file"`
	Subject           string   `json:"subject,omitempty"`
	Issuer            string   `json:"issuer,omitempty"`
	NotBefore         string   `json:"not_before,omitempty"`
	NotAfter          string   `json:"not_after,omitempty"`
	DaysLeft          int      `json:"days_left"`
	SANs              []string `json:"sans,omitempty"`
	IsSelfSigned      bool     `json:"is_self_signed"`
	SHA256Fingerprint string   `json:"sha256_fingerprint,omitempty"`
	HotReloadNote     string   `json:"hot_reload_note"`
	Error             string   `json:"error,omitempty"`
}

func (s *Server) resolveConsoleCertPaths(cfg *config.Config) (string, string, bool) {
	baseDir := "."
	if s.path != "" {
		baseDir = filepath.Dir(s.path)
	}
	resolve := func(p string) string {
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(baseDir, p)
	}
	if cfg != nil && cfg.Admin.TLSCertFile != "" && cfg.Admin.TLSKeyFile != "" {
		return resolve(cfg.Admin.TLSCertFile), resolve(cfg.Admin.TLSKeyFile), true
	}
	return filepath.Join(baseDir, "certs", "console.crt"), filepath.Join(baseDir, "certs", "console.key"), false
}

func inspectConsoleCert(certPath, keyPath string, configured bool) consoleCertInfo {
	info := consoleCertInfo{
		Configured:    configured,
		CertFile:      certPath,
		KeyFile:       keyPath,
		HotReloadNote: "更换证书后控制台将在 2 秒内自动热加载，无需重启服务；若此前为 HTTP 监听，首次启用 HTTPS 需重启服务。",
	}
	raw, err := os.ReadFile(certPath)
	if err != nil {
		if configured {
			info.Error = "无法读取证书文件: " + err.Error()
		}
		return info
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		info.Error = "证书文件不是有效的 PEM 格式"
		return info
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		info.Error = "无法解析 X.509 证书: " + err.Error()
		return info
	}
	sum := sha256.Sum256(cert.Raw)
	var sans []string
	for _, d := range cert.DNSNames {
		sans = append(sans, "DNS:"+d)
	}
	for _, ip := range cert.IPAddresses {
		sans = append(sans, "IP:"+ip.String())
	}
	daysLeft := int(time.Until(cert.NotAfter).Hours() / 24)
	info.Configured = true
	info.Subject = cert.Subject.String()
	info.Issuer = cert.Issuer.String()
	info.NotBefore = cert.NotBefore.UTC().Format(time.RFC3339)
	info.NotAfter = cert.NotAfter.UTC().Format(time.RFC3339)
	info.DaysLeft = daysLeft
	info.SANs = sans
	info.IsSelfSigned = cert.Subject.String() == cert.Issuer.String()
	info.SHA256Fingerprint = strings.ToUpper(hex.EncodeToString(sum[:]))
	return info
}

func writeCertAndKeyAtomically(certPath, keyPath string, certPEM, keyPEM []byte) (string, error) {
	if err := os.MkdirAll(filepath.Dir(certPath), 0o750); err != nil {
		return "", fmt.Errorf("create cert dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o750); err != nil {
		return "", fmt.Errorf("create key dir: %w", err)
	}
	ts := time.Now().UTC().Format("20060102150405")
	backupTag := ""
	if old, err := os.ReadFile(certPath); err == nil {
		_ = os.WriteFile(certPath+".bak."+ts, old, 0o640)
		backupTag = ts
	}
	if old, err := os.ReadFile(keyPath); err == nil {
		_ = os.WriteFile(keyPath+".bak."+ts, old, 0o600)
	}

	tmpCert := certPath + ".tmp." + ts
	tmpKey := keyPath + ".tmp." + ts
	if err := os.WriteFile(tmpCert, certPEM, 0o640); err != nil {
		return backupTag, fmt.Errorf("write temp cert: %w", err)
	}
	if err := os.WriteFile(tmpKey, keyPEM, 0o600); err != nil {
		_ = os.Remove(tmpCert)
		return backupTag, fmt.Errorf("write temp key: %w", err)
	}
	if err := os.Rename(tmpCert, certPath); err != nil {
		_ = os.Remove(tmpCert)
		_ = os.Remove(tmpKey)
		return backupTag, fmt.Errorf("replace cert: %w", err)
	}
	if err := os.Rename(tmpKey, keyPath); err != nil {
		_ = os.Remove(tmpKey)
		return backupTag, fmt.Errorf("replace key: %w", err)
	}
	return backupTag, nil
}

// v1SystemConsoleCert handles GET /api/v1/system/console-cert and PUT /api/v1/system/console-cert.
func (s *Server) v1SystemConsoleCert(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET", "PUT") {
		return
	}
	cfg := s.rt.Config()
	certPath, keyPath, configured := s.resolveConsoleCertPaths(cfg)
	if r.Method == "GET" {
		v1JSON(w, 200, "ok", inspectConsoleCert(certPath, keyPath, configured))
		return
	}

	var in struct {
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	certBytes := []byte(strings.TrimSpace(in.CertPEM) + "\n")
	keyBytes := []byte(strings.TrimSpace(in.KeyPEM) + "\n")
	if strings.TrimSpace(in.CertPEM) == "" || strings.TrimSpace(in.KeyPEM) == "" {
		v1Error(w, 400, "cert_pem 和 key_pem 均为必填项")
		return
	}
	pair, err := tls.X509KeyPair(certBytes, keyBytes)
	if err != nil {
		v1Error(w, 400, "证书与私钥校验失败（格式错误或公私钥不匹配）: "+err.Error())
		return
	}
	if len(pair.Certificate) == 0 {
		v1Error(w, 400, "证书内容为空")
		return
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		v1Error(w, 400, "无法解析叶证书: "+err.Error())
		return
	}
	if time.Now().After(leaf.NotAfter) {
		v1Error(w, 400, "拒绝导入已过期的证书（NotAfter="+leaf.NotAfter.UTC().Format(time.RFC3339)+"）")
		return
	}

	backupTag, err := writeCertAndKeyAtomically(certPath, keyPath, certBytes, keyBytes)
	if err != nil {
		v1Error(w, 500, "写入证书失败: "+err.Error())
		return
	}
	if !configured {
		_ = s.mutate(func(c *config.Config) error {
			c.Admin.TLSCertFile = certPath
			c.Admin.TLSKeyFile = keyPath
			return nil
		})
	}
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{
			Kind:   "management",
			Action: "CONSOLE_CERT_REPLACE",
			Msg:    fmt.Sprintf("subject=%s not_after=%s backup=%s", leaf.Subject.String(), leaf.NotAfter.UTC().Format(time.RFC3339), backupTag),
		})
	}
	v1JSON(w, 200, "控制台 HTTPS 证书已更换（2 秒内自动热加载生效）", inspectConsoleCert(certPath, keyPath, true))
}

// v1SystemConsoleCertSelfSign handles POST /api/v1/system/console-cert/selfsign.
func (s *Server) v1SystemConsoleCertSelfSign(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "POST") {
		return
	}
	var in struct {
		CommonName string   `json:"common_name"`
		Domains    []string `json:"domains"`
		IPs        []string `json:"ips"`
		Days       int      `json:"days"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	days := in.Days
	if days <= 0 {
		days = 3650
	}
	if days > 3650 {
		days = 3650
	}
	cn := strings.TrimSpace(in.CommonName)
	if cn == "" {
		cn = "localhost"
	}

	priv, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		v1Error(w, 500, "生成 RSA-3072 密钥失败: "+err.Error())
		return
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		v1Error(w, 500, "生成证书序列号失败: "+err.Error())
		return
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"FBI-WAF Self-Signed Console"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(time.Duration(days) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	if ip := net.ParseIP(cn); ip != nil {
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	} else if cn != "localhost" {
		tmpl.DNSNames = append(tmpl.DNSNames, cn)
	}
	for _, d := range in.Domains {
		if ds := strings.TrimSpace(d); ds != "" && ds != "localhost" && ds != cn {
			tmpl.DNSNames = append(tmpl.DNSNames, ds)
		}
	}
	for _, rawIP := range in.IPs {
		if ip := net.ParseIP(strings.TrimSpace(rawIP)); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		v1Error(w, 500, "签发自签证书失败: "+err.Error())
		return
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})

	cfg := s.rt.Config()
	certPath, keyPath, configured := s.resolveConsoleCertPaths(cfg)
	if _, err := writeCertAndKeyAtomically(certPath, keyPath, certPEM, keyPEM); err != nil {
		v1Error(w, 500, "写入自签证书失败: "+err.Error())
		return
	}
	if !configured {
		_ = s.mutate(func(c *config.Config) error {
			c.Admin.TLSCertFile = certPath
			c.Admin.TLSKeyFile = keyPath
			return nil
		})
	}
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{
			Kind:   "management",
			Action: "CONSOLE_CERT_SELFSIGN",
			Msg:    fmt.Sprintf("cn=%s days=%d", cn, days),
		})
	}
	v1JSON(w, 200, "已重新生成自签 HTTPS 证书（2 秒内自动热加载生效）", inspectConsoleCert(certPath, keyPath, true))
}
