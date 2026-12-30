package site

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"fbiwaf/internal/tx"
)

// serveChallengePage embeds the trusted proof-of-work widget in the configured
// response page. Only this system script receives the per-response CSP nonce.
func (r *Runtime) serveChallengePage(w http.ResponseWriter, req *http.Request, t *tx.Transaction) {
	var nonceBytes [24]byte
	if _, err := io.ReadFull(rand.Reader, nonceBytes[:]); err != nil {
		r.ServeErrorPage(w, req, http.StatusServiceUnavailable)
		return
	}
	nonce := base64.StdEncoding.EncodeToString(nonceBytes[:])
	visitor, _ := json.Marshal(t.ID)
	reloadSafe := req.Method == http.MethodGet || req.Method == http.MethodHead
	widget := fmt.Sprintf(challengeWidget, nonce, visitor, reloadSafe)
	r.writeResponsePage(w, req, r.PickSite(req.Host), "challenge", http.StatusTooManyRequests, t.ID, widget, nonce)
}

// serveChallenge issues the bound token.
func (r *Runtime) serveChallenge(w http.ResponseWriter, req *http.Request, s *Site) {
	ip := tx.ClientIP(req, r.Config().Server.ProxyIPHeader, r.trustedPrefixes())
	mgr := r.ccm
	if s != nil && s.ccm != nil {
		mgr = s.ccm
	}
	if mgr == nil || s == nil || s.Cfg.RunMode == "mirror" || req.Method != http.MethodGet || req.Header.Get("Origin") != "" || req.Header.Get("Sec-Fetch-Site") == "cross-site" || req.URL.Query().Get("v") == "" {
		r.writeResponsePage(w, req, s, "error", http.StatusBadRequest, reqID(req), "", "")
		return
	}
	diff := mgr.CurrentDifficulty()
	ticket := mgr.IssueChallengeWithDifficulty(ip, req.UserAgent(), ccScope(s, req.Host), diff)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-FBIWAF-Difficulty", strconv.Itoa(diff))
	_, _ = io.WriteString(w, ticket)
}

func (r *Runtime) solveChallenge(w http.ResponseWriter, req *http.Request, s *Site) {
	if s == nil || s.ccm == nil || s.Cfg.RunMode == "mirror" || req.Method != http.MethodPost || (req.Header.Get("Origin") != "" && !strings.EqualFold(req.Header.Get("Origin"), requestOrigin(req))) || req.Header.Get("Sec-Fetch-Site") == "cross-site" {
		r.writeResponsePage(w, req, s, "error", http.StatusForbidden, reqID(req), "", "")
		return
	}
	if req.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		r.writeResponsePage(w, req, s, "error", http.StatusUnsupportedMediaType, reqID(req), "", "")
		return
	}
	if req.ContentLength < 0 || req.ContentLength > 512 {
		r.writeResponsePage(w, req, s, "error", http.StatusBadRequest, reqID(req), "", "")
		return
	}
	if err := req.ParseForm(); err != nil {
		r.writeResponsePage(w, req, s, "error", http.StatusBadRequest, reqID(req), "", "")
		return
	}
	ip := tx.ClientIP(req, r.Config().Server.ProxyIPHeader, r.trustedPrefixes())
	token, ttl, ok := s.ccm.SolveChallenge(ip, req.UserAgent(), ccScope(s, req.Host), req.Form.Get("ticket"), req.Form.Get("solution"))
	if !ok {
		r.writeResponsePage(w, req, s, "error", http.StatusForbidden, reqID(req), "", "")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "fbiwaf_cc", Value: token, Path: "/", Expires: time.Now().Add(ttl), MaxAge: int(ttl.Seconds()), HttpOnly: true, Secure: req.TLS != nil, SameSite: http.SameSiteLaxMode})
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "ok")
}

func ccScope(s *Site, host string) string {
	return s.Cfg.ID + "|" + strings.ToLower(strings.TrimSuffix(host, "."))
}

func requestOrigin(req *http.Request) string {
	scheme := "http"
	if req.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + req.Host
}

// fmt parameters: CSP nonce, JSON-encoded visitor literal, safe-reload boolean.
// The script finds controls relative to itself, never in a custom template.
const challengeWidget = `<div class="fbiwaf-challenge">
<style>@keyframes fbi-spin{to{transform:rotate(360deg)}}.fbiwaf-challenge{text-align:center;padding:18px 20px;border-radius:12px;background:var(--soft,#f7f8fa);border:1px solid var(--line,#e5e6eb)}.fbiwaf-challenge .sp{width:34px;height:34px;border:3px solid rgba(0,181,120,.2);border-top-color:var(--accent,#00b578);border-radius:50%%;margin:0 auto 12px;animation:fbi-spin .85s linear infinite}.fbiwaf-challenge .ch-title{font-size:14px;font-weight:600;color:var(--ink,#1d2129)}.fbiwaf-challenge #s{margin:6px 0 14px;font-size:12.5px;color:var(--muted,#86909c)}.fbiwaf-challenge button{min-height:36px;padding:0 18px;border-radius:8px;border:1px solid var(--line,#e5e6eb);background:var(--card,#fff);color:var(--ink,#1d2129);font-size:13px;font-weight:600;cursor:pointer}.fbiwaf-challenge button:not(:disabled){background:var(--accent,#00b578);border-color:var(--accent,#00b578);color:#fff}.fbiwaf-challenge button:disabled{opacity:.55;cursor:not-allowed}</style>
<div class="sp" aria-hidden="true"></div><div class="ch-title">正在进行安全校验…</div>
<p id="s" role="status" aria-live="polite">正在计算安全验证令牌，通过后将自动继续访问</p>
<button type="button" disabled>重新验证</button>
<noscript>安全校验需要 JavaScript，请启用 JavaScript 后重新访问。请使用 HTTPS 和支持 WebCrypto 的浏览器。</noscript>
<script nonce="%s">
(function(){
  var v=%s, reloadSafe=%t, n=0, done=false;
  var widget=document.currentScript.parentElement;
  var status=widget.querySelector("#s"), button=widget.querySelector("button");
  function terminal(message){done=true;status.textContent=message;button.disabled=false;if(!reloadSafe)button.textContent="返回首页";}
  button.addEventListener("click",function(){if(!done)return;if(reloadSafe)location.reload();else location.assign("/");});
  if((typeof isSecureContext!=="undefined"&&!isSecureContext)||typeof crypto==="undefined"||!crypto.subtle||typeof crypto.subtle.digest!=="function"||typeof TextEncoder==="undefined"){
    terminal("当前环境无法进行校验，请使用 HTTPS 并启用支持 WebCrypto 的浏览器。");return;
  }
  function go(){
    if(done||n>=5)return;
    n++;
    return fetch("/.fbiwaf/challenge?v="+encodeURIComponent(v),{credentials:"same-origin",cache:"no-store"})
      .then(function(r){if(!r.ok)throw Error("ticket");return r.text().then(function(t){return [t,r.headers.get("X-FBIWAF-Difficulty")||"3"]})})
      .then(function(x){
        var ticket=x[0],zeros=Number(x[1]),i=0;
        if(!Number.isInteger(zeros)||zeros<1||zeros>6)throw Error("difficulty");
        function work(){
          var candidate=ticket+":"+i;
          return crypto.subtle.digest("SHA-256",new TextEncoder().encode(candidate)).then(function(buf){
            var hex=Array.from(new Uint8Array(buf)).map(function(b){return b.toString(16).padStart(2,"0")}).join("");
            if(hex.slice(0,zeros)==="0".repeat(zeros)){
              var form=new URLSearchParams({ticket:ticket,solution:String(i)});
              return fetch("/.fbiwaf/solve",{method:"POST",credentials:"same-origin",cache:"no-store",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:form}).then(function(r){if(!r.ok)throw Error("solve")});
            }
            if(++i>1000000)throw Error("work limit");
            return work();
          });
        }
        return work();
      })
      .then(function(){if(done)return;terminal(reloadSafe?"校验通过，正在跳转…":"验证通过，请返回原页面重新提交，或返回首页。");if(reloadSafe)location.reload()})
      .catch(function(){if(n<5)setTimeout(go,800);else terminal("校验未完成，请稍后刷新重试");});
  }
  setTimeout(go,300);
})();
</script></div>`

var (
	reAbsURL  = regexp.MustCompile(`(?i)(href|src|action)\s*=\s*"(https?://[^"]+)"`)
	reAbsURL2 = regexp.MustCompile(`(?i)(href|src|action)\s*=\s*'(https?://[^']+)'`)
)

// signLinkCryptMAC computes a site-bound HMAC-SHA256 tag for LinkCrypt URLs so
// /.fbiwaf/go/ cannot be abused as an unauthenticated Open Redirect.
func signLinkCryptMAC(secret, siteID, encoded string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("fbiwaf-linkcrypt-v1|"))
	mac.Write([]byte(siteID))
	mac.Write([]byte("|"))
	mac.Write([]byte(encoded))
	return hex.EncodeToString(mac.Sum(nil))[:24]
}

// verifySignedLinkCryptTarget validates "<sig24>.<base64url>" and returns the safe http(s) URL.
func verifySignedLinkCryptTarget(raw, secret, siteID string) (string, bool) {
	if secret == "" || raw == "" {
		return "", false
	}
	dot := strings.IndexByte(raw, '.')
	if dot != 24 || dot >= len(raw)-1 {
		return "", false
	}
	sig, encoded := raw[:dot], raw[dot+1:]
	want := signLinkCryptMAC(secret, siteID, encoded)
	if !hmac.Equal([]byte(sig), []byte(want)) {
		return "", false
	}
	targetBytes, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(targetBytes) == 0 || len(targetBytes) > 4096 {
		return "", false
	}
	target := string(targetBytes)
	if strings.ContainsAny(target, "\r\n\x00") {
		return "", false
	}
	u, perr := url.Parse(target)
	if perr != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", false
	}
	return u.String(), true
}

// rewriteBodyLinks is applied to HTML bodies when link encryption is on.
func rewriteBodyLinks(body, secret, siteID string) string {
	if secret == "" {
		return body
	}
	enc := func(raw string) string {
		b := base64.RawURLEncoding.EncodeToString([]byte(raw))
		return "/.fbiwaf/go/" + signLinkCryptMAC(secret, siteID, b) + "." + b
	}
	body = reAbsURL.ReplaceAllStringFunc(body, func(m string) string {
		sub := reAbsURL.FindStringSubmatch(m)
		if len(sub) < 3 || strings.HasPrefix(sub[2], "/.fbiwaf/") {
			return m
		}
		return sub[1] + `="` + enc(sub[2]) + `"`
	})
	body = reAbsURL2.ReplaceAllStringFunc(body, func(m string) string {
		sub := reAbsURL2.FindStringSubmatch(m)
		if len(sub) < 3 || strings.HasPrefix(sub[2], "/.fbiwaf/") {
			return m
		}
		return sub[1] + `="` + enc(sub[2]) + `"`
	})
	return body
}

func containsIP(list []string, ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	for _, item := range list {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			if p, err := netip.ParsePrefix(item); err == nil && p.Contains(ip) {
				return true
			}
			continue
		}
		if strings.Contains(item, "-") {
			parts := strings.SplitN(item, "-", 2)
			a, err1 := netip.ParseAddr(strings.TrimSpace(parts[0]))
			b, err2 := netip.ParseAddr(strings.TrimSpace(parts[1]))
			if err1 == nil && err2 == nil && ip.Compare(a) >= 0 && ip.Compare(b) <= 0 {
				return true
			}
			continue
		}
		if a, err := netip.ParseAddr(item); err == nil && a == ip {
			return true
		}
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
