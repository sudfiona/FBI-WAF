package dynamic

import (
	"encoding/base64"
	"fmt"
	"html"
	"math/rand/v2"
	"regexp"
	"strconv"
	"strings"
)

// Engine implements 网页动态防护: every HTML response is rewritten so that
// inline scripts are wrapped in a per-response XOR+base64 decoder, hidden
// form fields carry an HMAC nonce, and a lightweight debugger/deobfuscation
// guard runs before any page script. This defeats naive scrapers that parse
// the original HTML, replay form posts, or read source through devtools.
type Engine struct{}

// New returns a dynamic protection engine.
func New() *Engine {
	return &Engine{}
}

var (
	reScript = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	reForm   = regexp.MustCompile(`(?is)<form\b([^>]*)>`)
	reSRI    = regexp.MustCompile(`(?i)\sintegrity\s*=\s*("[^"]*"|'[^']*')`)
)

// GuardJS is injected once per document.
const guardJS = `
(function(){
  var t0=Date.now();
  setInterval(function(){
    var d1=Date.now()-t0;
    debugger;
    var d2=Date.now()-t0;
    if(d2-d1>120){
      document.documentElement.innerHTML='<h1 style="font:600 20px sans-serif;padding:40px">Access denied</h1>';
    }
    t0=Date.now();
  },1500);
  try{
    Object.defineProperty(window,'__fbiwaf',{value:%s,writable:false,configurable:false});
  }catch(e){}
})();`

// Protect rewrites an HTML document. It returns the new body and whether it
// changed. nonce binds injected form fields to the client.
func (e *Engine) Protect(body []byte, nonce string) ([]byte, bool) {
	if len(body) == 0 {
		return body, false
	}
	htmlDoc := string(body)
	if !strings.Contains(htmlDoc, "<html") && !strings.Contains(htmlDoc, "<body") && !strings.Contains(htmlDoc, "<script") {
		return body, false
	}
	key := e.randByte()
	changed := false

	// 1. wrap every inline script in a decoder shim
	htmlDoc = reScript.ReplaceAllStringFunc(htmlDoc, func(m string) string {
		sub := reScript.FindStringSubmatch(m)
		if len(sub) < 3 {
			return m
		}
		attrs, code := sub[1], sub[2]
		if strings.Contains(attrs, "src=") || strings.TrimSpace(code) == "" {
			return m
		}
		if strings.Contains(attrs, "data-fbiwaf") {
			return m
		}
		changed = true
		payload := xor(b64(code), key)
		return fmt.Sprintf(`<script data-fbiwaf="1">(function(){var _k=%d,_p="%s",_s="";`+
			`var _d=function(x){try{return decodeURIComponent(escape(atob(x)))}catch(e){return atob(x)}};`+
			`var _u=_d(_p),_o="";for(var i=0;i<_u.length;i++){_o+=String.fromCharCode(_u.charCodeAt(i)^_k)};`+
			`(0,eval)(_o)})();</script>`, key, payload)
	})

	// 2. inject the debugger guard before the first script
	if idx := strings.Index(htmlDoc, "<script"); idx >= 0 {
		htmlDoc = htmlDoc[:idx] + "<script>" + fmt.Sprintf(guardJS, strconv.Quote(nonce)) + "</script>" + htmlDoc[idx:]
		changed = true
	}

	// 3. add a nonce field to every form, drop SRI so wrapped scripts still run
	if nonce != "" && reForm.MatchString(htmlDoc) {
		field := fmt.Sprintf(`<input type="hidden" name="__waf_nonce" value="%s">`, html.EscapeString(nonce))
		htmlDoc = reForm.ReplaceAllStringFunc(htmlDoc, func(m string) string {
			return m + field
		})
		changed = true
	}
	htmlDoc = reSRI.ReplaceAllString(htmlDoc, "")

	if !changed {
		return body, false
	}
	return []byte(htmlDoc), true
}

func (e *Engine) randByte() int {
	return 1 + rand.IntN(250)
}

func b64(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func xor(s string, k int) string {
	out := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		out[i] = s[i] ^ byte(k)
	}
	return base64.StdEncoding.EncodeToString(out)
}
