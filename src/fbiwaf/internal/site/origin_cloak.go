package site

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	OriginTSHeader  = "X-FBI-Origin-TS"
	OriginSigHeader = "X-FBI-Origin-Sig"
)

// SignOriginRequest attaches a timestamped HMAC-SHA256 origin-authentication
// signature to proxied upstream requests (httpwaf2.0 origin cloaking).
// Origin Nginx / backend apps can verify this signature and drop direct
// requests that bypass the WAF edge.
func SignOriginRequest(req *http.Request, siteID, secret string, now time.Time) {
	if req == nil || req.URL == nil || strings.TrimSpace(secret) == "" {
		return
	}
	ts := strconv.FormatInt(now.UTC().Unix(), 10)
	sig := computeOriginHMAC(secret, siteID, req.Method, req.URL.Path, ts)
	req.Header.Set(OriginTSHeader, ts)
	req.Header.Set(OriginSigHeader, sig)
}

// VerifyOriginSignature validates an upstream request's origin-cloaking HMAC
// within maxSkew to defeat direct-to-origin bypass and replay attacks.
func VerifyOriginSignature(req *http.Request, siteID, secret string, now time.Time, maxSkew time.Duration) bool {
	if req == nil || req.URL == nil || strings.TrimSpace(secret) == "" {
		return false
	}
	tsRaw := strings.TrimSpace(req.Header.Get(OriginTSHeader))
	sig := strings.TrimSpace(req.Header.Get(OriginSigHeader))
	if tsRaw == "" || sig == "" {
		return false
	}
	ts, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil {
		return false
	}
	if maxSkew <= 0 {
		maxSkew = 60 * time.Second
	}
	delta := now.UTC().Sub(time.Unix(ts, 0).UTC())
	if delta < 0 {
		delta = -delta
	}
	if delta > maxSkew {
		return false
	}
	want := computeOriginHMAC(secret, siteID, req.Method, req.URL.Path, tsRaw)
	return hmac.Equal([]byte(want), []byte(sig))
}

func computeOriginHMAC(secret, siteID, method, reqPath, ts string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(siteID))
	mac.Write([]byte("|"))
	mac.Write([]byte(strings.ToUpper(method)))
	mac.Write([]byte("|"))
	mac.Write([]byte(reqPath))
	mac.Write([]byte("|"))
	mac.Write([]byte(ts))
	return hex.EncodeToString(mac.Sum(nil))
}
