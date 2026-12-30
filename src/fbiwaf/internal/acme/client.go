package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	LetsEncryptProd    = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
	ChallengePrefix    = "/.well-known/acme-challenge/"
	DefaultRenewDays   = 30
)

// ManagedCert tracks one ACME-issued certificate and its auto-renewal metadata.
type ManagedCert struct {
	Domain         string   `json:"domain"`
	Domains        []string `json:"domains"`
	Source         string   `json:"source,omitempty"` // acme|upload|selfsigned
	Email          string   `json:"email"`
	DirectoryURL   string   `json:"directory_url"`
	CertFile       string   `json:"cert_file"`
	KeyFile        string   `json:"key_file"`
	Issuer         string   `json:"issuer,omitempty"`
	NotBefore      string   `json:"not_before,omitempty"`
	NotAfter       string   `json:"not_after,omitempty"`
	DaysLeft       int      `json:"days_left"`
	Fingerprint    string   `json:"fingerprint,omitempty"`
	AutoRenew      bool     `json:"auto_renew"`
	ApplyToConsole bool     `json:"apply_to_console,omitempty"`
	Status         string   `json:"status"` // active|renewing|error
	LastError      string   `json:"last_error,omitempty"`
	LastRenewedAt  string   `json:"last_renewed_at,omitempty"`
}

// ObtainRequest configures one-click ACME HTTP-01 certificate issuance.
type ObtainRequest struct {
	Domains        []string `json:"domains"`
	Email          string   `json:"email"`
	DirectoryURL   string   `json:"directory_url,omitempty"`
	Staging        bool     `json:"staging,omitempty"`
	AutoRenew      bool     `json:"auto_renew"`
	ApplyToConsole bool     `json:"apply_to_console,omitempty"`
}

type acmeDirectory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
}

// Manager handles RFC 8555 ACME v2 HTTP-01 issuance, challenge serving, and automatic renewal.
type Manager struct {
	mu           sync.RWMutex
	dir          string
	httpClient   *http.Client
	challenges   map[string]string // token -> keyAuthorization
	certs        map[string]*ManagedCert
	onCertIssued func(domain, certPath, keyPath string, applyToConsole bool)
	stopCh       chan struct{}
	stopOnce     sync.Once
}

// NewManager creates an ACME manager rooted at dataDir/acme.
func NewManager(baseDir string, httpClient *http.Client) *Manager {
	if baseDir == "" {
		baseDir = "data"
	}
	dir := filepath.Join(baseDir, "acme")
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	m := &Manager{
		dir:        dir,
		httpClient: httpClient,
		challenges: make(map[string]string),
		certs:      make(map[string]*ManagedCert),
		stopCh:     make(chan struct{}),
	}
	m.loadState()
	return m
}

// SetOnCertIssued registers a callback invoked whenever a certificate is issued or renewed.
func (m *Manager) SetOnCertIssued(fn func(domain, certPath, keyPath string, applyToConsole bool)) {
	m.mu.Lock()
	m.onCertIssued = fn
	m.mu.Unlock()
}

// ServeHTTP01 handles /.well-known/acme-challenge/<token> directly in the gateway.
// Returns true if the request was an ACME challenge request.
func (m *Manager) ServeHTTP01(w http.ResponseWriter, r *http.Request) bool {
	if m == nil || !strings.HasPrefix(r.URL.Path, ChallengePrefix) {
		return false
	}
	token := strings.TrimPrefix(r.URL.Path, ChallengePrefix)
	if token == "" || strings.Contains(token, "/") {
		http.NotFound(w, r)
		return true
	}
	m.mu.RLock()
	keyAuth, ok := m.challenges[token]
	m.mu.RUnlock()
	if !ok {
		http.NotFound(w, r)
		return true
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(keyAuth))
	return true
}

// StartAutoRenew launches a background goroutine that renews certificates expiring within 30 days.
func (m *Manager) StartAutoRenew() {
	go func() {
		ticker := time.NewTicker(12 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-m.stopCh:
				return
			case <-ticker.C:
				m.CheckAndRenewAll(context.Background())
			}
		}
	}()
}

// Close stops the background auto-renewal loop.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.stopOnce.Do(func() { close(m.stopCh) })
}

// List returns all ACME-managed certificates with refreshed expiry days.
func (m *Manager) List() []ManagedCert {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	out := make([]ManagedCert, 0, len(m.certs))
	for _, c := range m.certs {
		cp := *c
		if cp.NotAfter != "" {
			if t, err := time.Parse(time.RFC3339, cp.NotAfter); err == nil {
				cp.DaysLeft = int(time.Until(t).Hours() / 24)
			}
		}
		out = append(out, cp)
	}
	m.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out
}

// CheckAndRenewAll renews all auto-renew certificates expiring within DefaultRenewDays.
func (m *Manager) CheckAndRenewAll(ctx context.Context) int {
	list := m.List()
	renewed := 0
	for _, c := range list {
		if !c.AutoRenew || c.DaysLeft > DefaultRenewDays {
			continue
		}
		if _, err := m.Renew(ctx, c.Domain); err != nil {
			log.Printf("[acme] 自动续签 %s 失败: %v", c.Domain, err)
		} else {
			log.Printf("[acme] 自动续签 %s 成功", c.Domain)
			renewed++
		}
	}
	return renewed
}

// Renew immediately re-issues an existing managed certificate.
func (m *Manager) Renew(ctx context.Context, domain string) (ManagedCert, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	m.mu.RLock()
	cur, ok := m.certs[domain]
	m.mu.RUnlock()
	if !ok {
		return ManagedCert{}, fmt.Errorf("未找到域名 %q 的 ACME 证书记录", domain)
	}
	return m.Obtain(ctx, ObtainRequest{
		Domains:        cur.Domains,
		Email:          cur.Email,
		DirectoryURL:   cur.DirectoryURL,
		AutoRenew:      cur.AutoRenew,
		ApplyToConsole: cur.ApplyToConsole,
	})
}

// Delete removes a managed certificate record (files on disk are preserved as backup).
func (m *Manager) Delete(domain string) bool {
	domain = strings.ToLower(strings.TrimSpace(domain))
	m.mu.Lock()
	_, ok := m.certs[domain]
	if ok {
		delete(m.certs, domain)
	}
	m.mu.Unlock()
	if ok {
		m.saveState()
	}
	return ok
}

// Obtain executes a full RFC 8555 ACME v2 HTTP-01 issuance flow.
func (m *Manager) Obtain(ctx context.Context, req ObtainRequest) (ManagedCert, error) {
	var domains []string
	seen := make(map[string]bool)
	for _, d := range req.Domains {
		dl := strings.ToLower(strings.TrimSpace(d))
		if dl == "" || seen[dl] {
			continue
		}
		if strings.ContainsAny(dl, " /\\*?@:") {
			return ManagedCert{}, fmt.Errorf("HTTP-01 申请不支持无效或通配符域名 %q", d)
		}
		seen[dl] = true
		domains = append(domains, dl)
	}
	if len(domains) == 0 {
		return ManagedCert{}, errors.New("至少需要一个有效域名")
	}
	email := strings.TrimSpace(req.Email)
	if email == "" || !strings.Contains(email, "@") {
		return ManagedCert{}, errors.New("请提供有效的联系邮箱（用于 Let's Encrypt 账户注册与到期提醒）")
	}

	dirURL := strings.TrimSpace(req.DirectoryURL)
	if dirURL == "" {
		if req.Staging {
			dirURL = LetsEncryptStaging
		} else {
			dirURL = LetsEncryptProd
		}
	}

	if err := os.MkdirAll(filepath.Join(m.dir, "certs"), 0o750); err != nil {
		return ManagedCert{}, fmt.Errorf("create acme dir: %w", err)
	}
	acctKey, err := m.loadOrCreateAccountKey()
	if err != nil {
		return ManagedCert{}, err
	}

	// 1. Fetch ACME directory.
	dir, err := m.fetchDirectory(ctx, dirURL)
	if err != nil {
		return ManagedCert{}, fmt.Errorf("获取 ACME 目录失败: %w", err)
	}

	// 2. Get initial replay nonce.
	nonce, err := m.fetchNonce(ctx, dir.NewNonce)
	if err != nil {
		return ManagedCert{}, fmt.Errorf("获取 ACME Nonce 失败: %w", err)
	}

	// 3. Register or retrieve account (newAccount).
	acctPayload := map[string]any{
		"termsOfServiceAgreed": true,
		"contact":              []string{"mailto:" + email},
	}
	acctResp, acctHdr, nextNonce, err := m.signedPost(ctx, dir.NewAccount, acctKey, "", nonce, acctPayload)
	if err != nil {
		return ManagedCert{}, fmt.Errorf("注册 ACME 账户失败: %w", err)
	}
	_ = acctResp
	nonce = nextNonce
	kid := acctHdr.Get("Location")
	if kid == "" {
		return ManagedCert{}, errors.New("ACME 服务端未返回账户 Location")
	}

	// 4. Create new order.
	identifiers := make([]map[string]string, 0, len(domains))
	for _, d := range domains {
		identifiers = append(identifiers, map[string]string{"type": "dns", "value": d})
	}
	orderBody, orderHdr, nextNonce, err := m.signedPost(ctx, dir.NewOrder, acctKey, kid, nonce, map[string]any{
		"identifiers": identifiers,
	})
	if err != nil {
		return ManagedCert{}, fmt.Errorf("创建 ACME 订单失败: %w", err)
	}
	nonce = nextNonce
	orderURL := orderHdr.Get("Location")
	var order struct {
		Status         string   `json:"status"`
		Authorizations []string `json:"authorizations"`
		Finalize       string   `json:"finalize"`
		Certificate    string   `json:"certificate"`
	}
	if err := json.Unmarshal(orderBody, &order); err != nil {
		return ManagedCert{}, fmt.Errorf("解析订单响应失败: %w", err)
	}

	// 5. Complete HTTP-01 authorizations.
	thumbprint, err := jwkThumbprint(&acctKey.PublicKey)
	if err != nil {
		return ManagedCert{}, err
	}
	var activeTokens []string
	defer func() {
		m.mu.Lock()
		for _, tok := range activeTokens {
			delete(m.challenges, tok)
		}
		m.mu.Unlock()
	}()

	for _, authzURL := range order.Authorizations {
		authzBody, _, nextN, err := m.signedPost(ctx, authzURL, acctKey, kid, nonce, nil)
		if err != nil {
			return ManagedCert{}, fmt.Errorf("读取授权信息失败: %w", err)
		}
		nonce = nextN
		var authz struct {
			Status     string `json:"status"`
			Challenges []struct {
				Type   string `json:"type"`
				URL    string `json:"url"`
				Token  string `json:"token"`
				Status string `json:"status"`
			} `json:"challenges"`
		}
		if err := json.Unmarshal(authzBody, &authz); err != nil {
			return ManagedCert{}, fmt.Errorf("解析授权响应失败: %w", err)
		}
		if authz.Status == "valid" {
			continue
		}
		var chURL, chToken string
		for _, ch := range authz.Challenges {
			if ch.Type == "http-01" {
				chURL = ch.URL
				chToken = ch.Token
				break
			}
		}
		if chURL == "" || chToken == "" {
			return ManagedCert{}, errors.New("ACME 服务端未提供 http-01 校验方式")
		}
		keyAuth := chToken + "." + thumbprint
		m.mu.Lock()
		m.challenges[chToken] = keyAuth
		m.mu.Unlock()
		activeTokens = append(activeTokens, chToken)

		// Trigger validation.
		_, _, nextN, err = m.signedPost(ctx, chURL, acctKey, kid, nonce, map[string]any{})
		if err != nil {
			return ManagedCert{}, fmt.Errorf("触发 HTTP-01 校验失败: %w", err)
		}
		nonce = nextN

		// Poll authorization until valid or invalid.
		valid := false
		for i := 0; i < 30; i++ {
			select {
			case <-ctx.Done():
				return ManagedCert{}, ctx.Err()
			case <-time.After(time.Second):
			}
			ab, _, nn, err := m.signedPost(ctx, authzURL, acctKey, kid, nonce, nil)
			if err != nil {
				return ManagedCert{}, fmt.Errorf("轮询授权状态失败: %w", err)
			}
			nonce = nn
			var st struct {
				Status string `json:"status"`
			}
			_ = json.Unmarshal(ab, &st)
			if st.Status == "valid" {
				valid = true
				break
			}
			if st.Status == "invalid" {
				return ManagedCert{}, fmt.Errorf("HTTP-01 域名验证失败（请确认域名已解析到本机且 80 端口可达）: %s", string(ab))
			}
		}
		if !valid {
			return ManagedCert{}, errors.New("HTTP-01 验证超时，请检查域名 DNS 解析与 80 端口连通性")
		}
	}

	// 6. Generate leaf private key + CSR and finalize order.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return ManagedCert{}, fmt.Errorf("生成证书密钥失败: %w", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domains[0]},
		DNSNames: domains,
	}, leafKey)
	if err != nil {
		return ManagedCert{}, fmt.Errorf("生成 CSR 失败: %w", err)
	}

	finBody, _, nextNonce, err := m.signedPost(ctx, order.Finalize, acctKey, kid, nonce, map[string]any{
		"csr": base64.RawURLEncoding.EncodeToString(csrDER),
	})
	if err != nil {
		return ManagedCert{}, fmt.Errorf("提交 CSR 签发失败: %w", err)
	}
	nonce = nextNonce
	_ = json.Unmarshal(finBody, &order)

	// Poll order until certificate URL is ready.
	for i := 0; i < 30 && order.Certificate == ""; i++ {
		if orderURL == "" {
			break
		}
		select {
		case <-ctx.Done():
			return ManagedCert{}, ctx.Err()
		case <-time.After(time.Second):
		}
		ob, _, nn, err := m.signedPost(ctx, orderURL, acctKey, kid, nonce, nil)
		if err != nil {
			return ManagedCert{}, fmt.Errorf("轮询订单签发失败: %w", err)
		}
		nonce = nn
		_ = json.Unmarshal(ob, &order)
		if order.Status == "invalid" {
			return ManagedCert{}, fmt.Errorf("证书签发订单失败: %s", string(ob))
		}
	}
	if order.Certificate == "" {
		return ManagedCert{}, errors.New("ACME 订单未返回证书下载地址")
	}

	// 7. Download fullchain certificate PEM.
	certPEM, _, _, err := m.signedPost(ctx, order.Certificate, acctKey, kid, nonce, nil)
	if err != nil {
		return ManagedCert{}, fmt.Errorf("下载签发证书失败: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return ManagedCert{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	// Parse leaf cert for metadata.
	blk, _ := pem.Decode(certPEM)
	if blk == nil {
		return ManagedCert{}, errors.New("下载的证书不是有效的 PEM 格式")
	}
	leafCert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return ManagedCert{}, fmt.Errorf("解析已签发证书失败: %w", err)
	}

	primary := domains[0]
	certPath := filepath.Join(m.dir, "certs", primary+".crt")
	keyPath := filepath.Join(m.dir, "certs", primary+".key")
	if err := os.WriteFile(certPath, certPEM, 0o640); err != nil {
		return ManagedCert{}, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return ManagedCert{}, err
	}

	mc := ManagedCert{
		Domain:         primary,
		Domains:        domains,
		Email:          email,
		DirectoryURL:   dirURL,
		CertFile:       certPath,
		KeyFile:        keyPath,
		Issuer:         leafCert.Issuer.String(),
		NotBefore:      leafCert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:       leafCert.NotAfter.UTC().Format(time.RFC3339),
		DaysLeft:       int(time.Until(leafCert.NotAfter).Hours() / 24),
		AutoRenew:      req.AutoRenew,
		ApplyToConsole: req.ApplyToConsole,
		Status:         "active",
		LastRenewedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	m.mu.Lock()
	m.certs[primary] = &mc
	cb := m.onCertIssued
	m.mu.Unlock()
	m.saveState()

	if cb != nil {
		cb(primary, certPath, keyPath, req.ApplyToConsole)
	}
	return mc, nil
}

func (m *Manager) loadOrCreateAccountKey() (*ecdsa.PrivateKey, error) {
	keyPath := filepath.Join(m.dir, "account.key")
	if raw, err := os.ReadFile(keyPath); err == nil {
		if blk, _ := pem.Decode(raw); blk != nil {
			if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
				return k, nil
			}
		}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	_ = os.MkdirAll(m.dir, 0o750)
	_ = os.WriteFile(keyPath, pemBytes, 0o600)
	return k, nil
}

func (m *Manager) fetchDirectory(ctx context.Context, url string) (acmeDirectory, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return acmeDirectory{}, err
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return acmeDirectory{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return acmeDirectory{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var dir acmeDirectory
	if err := json.NewDecoder(resp.Body).Decode(&dir); err != nil {
		return acmeDirectory{}, err
	}
	return dir, nil
}

func (m *Manager) fetchNonce(ctx context.Context, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	n := resp.Header.Get("Replay-Nonce")
	if n == "" {
		return "", errors.New("missing Replay-Nonce header")
	}
	return n, nil
}

func (m *Manager) signedPost(ctx context.Context, targetURL string, key *ecdsa.PrivateKey, kid, nonce string, payload any) ([]byte, http.Header, string, error) {
	prot := map[string]any{
		"alg":   "ES256",
		"nonce": nonce,
		"url":   targetURL,
	}
	if kid != "" {
		prot["kid"] = kid
	} else {
		prot["jwk"] = ecJWK(&key.PublicKey)
	}
	protJSON, err := json.Marshal(prot)
	if err != nil {
		return nil, nil, "", err
	}
	protB64 := base64.RawURLEncoding.EncodeToString(protJSON)

	var payB64 string
	if payload != nil {
		payJSON, err := json.Marshal(payload)
		if err != nil {
			return nil, nil, "", err
		}
		payB64 = base64.RawURLEncoding.EncodeToString(payJSON)
	}

	signingInput := protB64 + "." + payB64
	sum := sha256.Sum256([]byte(signingInput))
	rSig, sSig, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		return nil, nil, "", err
	}
	sigBytes := make([]byte, 64)
	rBytes := rSig.Bytes()
	sBytes := sSig.Bytes()
	copy(sigBytes[32-len(rBytes):32], rBytes)
	copy(sigBytes[64-len(sBytes):64], sBytes)

	jwsBody, _ := json.Marshal(map[string]string{
		"protected": protB64,
		"payload":   payB64,
		"signature": base64.RawURLEncoding.EncodeToString(sigBytes),
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(jwsBody))
	if err != nil {
		return nil, nil, "", err
	}
	req.Header.Set("Content-Type", "application/jose+json")
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, nil, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	nextNonce := resp.Header.Get("Replay-Nonce")
	if resp.StatusCode >= 300 {
		return body, resp.Header, nextNonce, fmt.Errorf("ACME HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, resp.Header, nextNonce, nil
}

func ecJWK(pub *ecdsa.PublicKey) map[string]string {
	var xBytes, yBytes []byte
	if raw, err := pub.Bytes(); err == nil && len(raw) == 65 && raw[0] == 0x04 {
		xBytes = raw[1:33]
		yBytes = raw[33:65]
	} else {
		xBytes = make([]byte, 32)
		yBytes = make([]byte, 32)
	}
	return map[string]string{
		"crv": "P-256",
		"kty": "EC",
		"x":   base64.RawURLEncoding.EncodeToString(xBytes),
		"y":   base64.RawURLEncoding.EncodeToString(yBytes),
	}
}

func jwkThumbprint(pub *ecdsa.PublicKey) (string, error) {
	jwk := ecJWK(pub)
	// RFC 7638 canonical lexicographic key order: crv, kty, x, y.
	canon := fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`, jwk["crv"], jwk["kty"], jwk["x"], jwk["y"])
	sum := sha256.Sum256([]byte(canon))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func (m *Manager) statePath() string {
	return filepath.Join(m.dir, "state.json")
}

func (m *Manager) loadState() {
	raw, err := os.ReadFile(m.statePath())
	if err != nil {
		return
	}
	var list []ManagedCert
	if json.Unmarshal(raw, &list) != nil {
		return
	}
	m.mu.Lock()
	for i := range list {
		c := list[i]
		m.certs[c.Domain] = &c
	}
	m.mu.Unlock()
}

func (m *Manager) saveState() {
	list := m.List()
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return
	}
	_ = os.MkdirAll(m.dir, 0o750)
	_ = os.WriteFile(m.statePath(), raw, 0o640)
}

// ImportManual validates a user-uploaded PEM certificate + private key pair, stores it
// under the managed certificate directory, and triggers site/console binding callbacks.
func (m *Manager) ImportManual(certPEM, keyPEM []byte, applyToConsole bool) (*ManagedCert, error) {
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return nil, fmt.Errorf("证书与私钥不匹配或 PEM 格式无效: %w", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, errors.New("无法解析证书 PEM 内容")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("无法解析 X.509 证书: %w", err)
	}
	var domains []string
	seen := map[string]bool{}
	addDom := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" && !seen[d] {
			seen[d] = true
			domains = append(domains, d)
		}
	}
	for _, d := range leaf.DNSNames {
		addDom(d)
	}
	for _, ip := range leaf.IPAddresses {
		addDom(ip.String())
	}
	if len(domains) == 0 {
		addDom(leaf.Subject.CommonName)
	}
	if len(domains) == 0 {
		return nil, errors.New("证书中未包含有效的域名 (SAN/CN)")
	}
	primary := domains[0]
	safeName := strings.NewReplacer("*", "_wild_", ":", "_", "/", "_", "\\", "_", "..", "_", "\x00", "").Replace(primary)
	safeName = strings.Trim(safeName, ".")
	if safeName == "" {
		return nil, errors.New("证书域名包含非法字符")
	}
	certsDir := filepath.Join(m.dir, "certs")
	if err := os.MkdirAll(certsDir, 0o750); err != nil {
		return nil, fmt.Errorf("create certs dir: %w", err)
	}
	certPath := filepath.Join(certsDir, safeName+".crt")
	keyPath := filepath.Join(certsDir, safeName+".key")
	if rel, err := filepath.Rel(certsDir, certPath); err != nil || strings.HasPrefix(rel, "..") {
		return nil, errors.New("证书路径越界")
	}
	if err := os.WriteFile(certPath, certPEM, 0o640); err != nil {
		return nil, fmt.Errorf("write cert file: %w", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("write key file: %w", err)
	}
	sum := sha256.Sum256(leaf.Raw)
	mc := &ManagedCert{
		Domain:         primary,
		Domains:        domains,
		Source:         "upload",
		CertFile:       certPath,
		KeyFile:        keyPath,
		Issuer:         leaf.Issuer.CommonName,
		NotBefore:      leaf.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:       leaf.NotAfter.UTC().Format(time.RFC3339),
		DaysLeft:       int(time.Until(leaf.NotAfter).Hours() / 24),
		Fingerprint:    strings.ToUpper(hex.EncodeToString(sum[:])),
		AutoRenew:      false,
		ApplyToConsole: applyToConsole,
		Status:         "active",
		LastRenewedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	if mc.Issuer == "" {
		mc.Issuer = leaf.Issuer.String()
	}
	m.mu.Lock()
	m.certs[primary] = mc
	cb := m.onCertIssued
	m.mu.Unlock()
	m.saveState()
	if cb != nil {
		cb(primary, certPath, keyPath, applyToConsole)
	}
	cp := *mc
	return &cp, nil
}

// Get returns a copy of a managed certificate by primary domain.
func (m *Manager) Get(domain string) (*ManagedCert, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	mc, ok := m.certs[strings.ToLower(strings.TrimSpace(domain))]
	if !ok {
		return nil, false
	}
	cp := *mc
	if cp.Source == "" {
		cp.Source = "acme"
	}
	return &cp, true
}

// ReadCertPEM reads the public certificate chain PEM for download (never exposes private key).
func (m *Manager) ReadCertPEM(domain string) ([]byte, error) {
	mc, ok := m.Get(domain)
	if !ok {
		return nil, errors.New("certificate not found")
	}
	return os.ReadFile(mc.CertFile)
}

// MarkApplyToConsole marks a certificate as applied to the admin console and triggers the callback.
func (m *Manager) MarkApplyToConsole(domain string) (*ManagedCert, error) {
	key := strings.ToLower(strings.TrimSpace(domain))
	m.mu.Lock()
	mc, ok := m.certs[key]
	if !ok {
		m.mu.Unlock()
		return nil, errors.New("certificate not found")
	}
	for _, c := range m.certs {
		c.ApplyToConsole = (c.Domain == mc.Domain)
	}
	certPath, keyPath := mc.CertFile, mc.KeyFile
	cb := m.onCertIssued
	cp := *mc
	m.mu.Unlock()
	m.saveState()
	if cb != nil {
		cb(cp.Domain, certPath, keyPath, true)
	}
	return &cp, nil
}
