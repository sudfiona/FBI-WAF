// Command responsepagee2e runs isolated, loopback-only production gateways for
// public response page browser verification. It is not a production entrypoint.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/responsepage"
	"fbiwaf/internal/rules"
	"fbiwaf/internal/site"
)

func main() {
	state := flag.String("state-dir", "", "private disposable fixture directory")
	ready := flag.String("ready-file", "", "JSON endpoint manifest")
	flag.Parse()
	if *state == "" || *ready == "" {
		panic("-state-dir and -ready-file are required")
	}
	var servers []*http.Server
	var runtimes []*site.Runtime
	var logs []*audit.Logger
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, s := range servers {
			_ = s.Shutdown(ctx)
		}
		for _, r := range runtimes {
			r.Close()
		}
		for _, log := range logs {
			_ = log.Close()
		}
	}()
	start := func(handler http.Handler) string {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			panic(err)
		}
		s := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
		servers = append(servers, s)
		go func() {
			if err := s.Serve(listener); err != nil && err != http.ErrServerClosed {
				fmt.Fprintln(os.Stderr, err)
			}
		}()
		return "http://" + listener.Addr().String()
	}
	origin := start(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-E2E-Origin", "real-upstream")
		_, _ = io.WriteString(w, "<!doctype html><meta charset=utf-8><title>Origin success</title><h1 id=origin-ok>真实回源成功 / upstream-ok</h1>")
	}))
	unavailable, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	unavailableURL := "http://" + unavailable.Addr().String()
	_ = unavailable.Close()
	customHTML := `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{title}} · {{brand_name}}</title><style>*{box-sizing:border-box}body{margin:0;padding:32px 20px;min-height:100vh;background:#eef6f3;color:#183c32;font:16px/1.6 system-ui,sans-serif}main{max-width:680px;margin:8vh auto;padding:32px;background:#fff;border:1px solid #c8ded5;border-top:5px solid {{accent_color}};border-radius:18px;overflow-wrap:anywhere}h1{font-size:clamp(25px,5vw,36px);line-height:1.3}.brand{font-weight:700;color:{{accent_color}}}small{display:block;color:#4b665e}footer{margin-top:24px}a{color:{{accent_color}}}@media(prefers-color-scheme:dark){body{background:#101e19;color:#e2f3eb}main{background:#192b23;border-color:#365245}small{color:#b0cabe} }</style><main><div class="brand">{{brand_name}}</div><h1>{{title}}</h1><p>{{message}}</p><small>HTTP {{status}} · 请求编号 {{trace_id}}</small>WIDGET<footer>{{footer_text}} · <a href="{{support_url}}">{{support_text}}</a></footer></main><script>window.responsePageExecuted=true</script></html>`
	custom := responsepage.Config{BrandName: "青杉安全 · SYNTHETIC", AccentColor: "#087f68", SupportURL: origin + "/support", SupportText: "联系青杉管理员", FooterText: "青杉守护每一次连接", BlockTitle: "青杉安全访问拦截", ErrorTitle: "青杉服务暂时不可用", ChallengeTitle: "青杉连接安全验证", BlockMessage: "本次请求未通过站点安全策略，请联系网站管理员。", ErrorMessage: "服务正在恢复，请稍后重试。", ChallengeMessage: "请稍候，浏览器将自动完成安全校验。"}
	// Templates intentionally contain a non-nonced sentinel script. The browser
	// must block it while allowing only the trusted challenge widget's nonce.
	custom.BlockHTML = strings.Replace(customHTML, "WIDGET", "", 1)
	custom.ErrorHTML = custom.BlockHTML
	custom.ChallengeHTML = strings.Replace(customHTML, "WIDGET", "{{challenge}}", 1)
	if err := responsepage.Validate(custom); err != nil {
		panic(err)
	}
	endpoints := map[string]string{}
	for _, theme := range []string{"default", "custom"} {
		for _, kind := range []string{"block", "error", "challenge"} {
			name := theme + "_" + kind
			upstream := origin
			if kind == "error" {
				upstream = unavailableURL
			}
			cfg := &config.Config{Mode: config.ModeBlock, Admin: config.Admin{Secret: "synthetic-response-page-e2e-secret-32b"}, Rules: config.RuleSet{BodyLimit: 4096}, FeedbackDir: filepath.Join(*state, name, "feedback")}
			s := config.Site{ID: name, Name: name, Domains: []string{"*"}, Upstream: upstream, Mode: config.ModeBlock, RunMode: "reverse_proxy", CC: config.CC{Enabled: kind == "challenge", Challenge: true, RPS: 1, Burst: 1000, ChallengeTTL: 300, AutoBanSec: -1}}
			if theme == "custom" {
				s.ResponsePages = &custom
			}
			cfg.Sites = []config.Site{s}
			engine := rules.New(rules.Options{})
			if kind == "block" {
				engine.Load(map[string]string{"fixture.conf": `SecRule REQUEST_URI "@streq /denied" "id:918062,phase:1,deny,status:403,msg:'synthetic-private-rule-detail'"`})
			}
			if errors := engine.Stats().Errors; len(errors) != 0 {
				panic(errors)
			}
			logger, err := audit.New(filepath.Join(*state, name, "audit"), 1, 1000, false)
			if err != nil {
				panic(err)
			}
			logs = append(logs, logger)
			runtime := site.New(cfg, engine, logger)
			runtimes = append(runtimes, runtime)
			if len(runtime.Sites()) != 1 {
				panic("fixture site failed to load")
			}
			endpoints[name] = start(runtime)
		}
	}
	manifest, err := json.Marshal(endpoints)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(*ready, manifest, 0600); err != nil {
		panic(err)
	}
	fmt.Println(string(manifest))
	// Parent uses communicate() in finally, sending a newline or closing stdin.
	// Normal exit executes shutdown and closes runtime/audit resources above.
	bufio.NewScanner(os.Stdin).Scan()
}
