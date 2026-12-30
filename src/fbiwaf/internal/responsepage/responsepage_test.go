package responsepage

import (
	"encoding/json"
	"fmt"
	"html"
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		bad  bool
	}{
		{"defaults", Config{}, false},
		{"color", Config{AccentColor: "#aB09fF"}, false},
		{"short color", Config{AccentColor: "#fff"}, true},
		{"css injection", Config{AccentColor: "#ffffff;background:red"}, true},
		{"color whitespace", Config{AccentColor: " #ffffff"}, true},
		{"brand limit", Config{BrandName: strings.Repeat("界", 80)}, false},
		{"brand too long", Config{BrandName: strings.Repeat("界", 81)}, true},
		{"title too long", Config{ErrorTitle: strings.Repeat("a", 121)}, true},
		{"message too long", Config{BlockMessage: strings.Repeat("a", 1001)}, true},
		{"support too long", Config{SupportText: strings.Repeat("a", 121)}, true},
		{"footer too long", Config{FooterText: strings.Repeat("a", 241)}, true},
		{"invalid utf8", Config{BrandName: string([]byte{0xff})}, true},
		{"html boundary", Config{BlockHTML: strings.Repeat("a", maxHTMLBytes)}, false},
		{"html too large", Config{ErrorHTML: strings.Repeat("a", maxHTMLBytes+1)}, true},
		{"total boundary", Config{BlockHTML: strings.Repeat("a", maxHTMLBytes), ErrorHTML: strings.Repeat("b", maxHTMLBytes), ChallengeHTML: strings.Repeat("c", maxHTMLBytes-len("{{challenge}}")) + "{{challenge}}"}, false},
		{"known placeholders", Config{BlockHTML: "{{brand_name}} {{title}} {{message}} {{status}} {{trace_id}} {{support_url}} {{support_text}} {{footer_text}} {{accent_color}} {{challenge}}"}, false},
		{"unknown placeholder", Config{BlockHTML: "{{rule_message}}"}, true},
		{"go template expression", Config{ErrorHTML: "{{printf \"%s\" .Title}}"}, true},
		{"wrong case", Config{BlockHTML: "{{Title}}"}, true},
		{"spaced placeholder", Config{BlockHTML: "{{ title }}"}, true},
		{"unclosed placeholder", Config{ErrorHTML: "{{title}"}, true},
		{"stray delimiter", Config{BlockHTML: "hello }}"}, true},
		{"ambiguous context", Config{BlockHTML: `<a href="{{title}}`}, true},
		{"challenge missing", Config{ChallengeHTML: "<p>Verification</p>"}, true},
		{"challenge duplicate", Config{ChallengeHTML: "{{challenge}}{{challenge}}"}, true},
		{"challenge once", Config{ChallengeHTML: "<main>{{challenge}}</main>"}, false},
		{"challenge in comment", Config{ChallengeHTML: "<!-- {{challenge}} -->"}, true},
		{"challenge in attribute", Config{ChallengeHTML: `<div data-widget="{{challenge}}"></div>`}, true},
		{"challenge in script", Config{ChallengeHTML: "<script>var x='{{challenge}}'</script>"}, true},
		{"challenge in style", Config{ChallengeHTML: "<style>{{challenge}}</style>"}, true},
		{"challenge in textarea", Config{ChallengeHTML: "<textarea>{{challenge}}</textarea>"}, true},
		{"challenge in template", Config{ChallengeHTML: "<template><div>{{challenge}}</div></template>"}, true},
		{"challenge nested template", Config{ChallengeHTML: "<template><template></template>{{challenge}}</template>"}, true},
		{"challenge self closing template", Config{ChallengeHTML: "<template/>{{challenge}}"}, true},
		{"challenge after template", Config{ChallengeHTML: "<template>hidden</template><main>{{challenge}}</main>"}, false},
		{"challenge in head", Config{ChallengeHTML: "<html><head>{{challenge}}</head><body></body></html>"}, true},
		{"challenge in noscript", Config{ChallengeHTML: "<noscript>{{challenge}}</noscript>"}, true},
		{"challenge in SVG", Config{ChallengeHTML: "<svg><text>{{challenge}}</text></svg>"}, true},
		{"challenge in iframe", Config{ChallengeHTML: "<iframe>{{challenge}}</iframe>"}, true},
		{"challenge in select", Config{ChallengeHTML: "<select>{{challenge}}</select>"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := Validate(tt.cfg); (err != nil) != tt.bad {
				t.Fatalf("Validate error = %v, want error %v", err, tt.bad)
			}
		})
	}
}

func TestSupportURL(t *testing.T) {
	for _, value := range []string{"https://example.com/help?a=1&b=2", "http://localhost:8080/contact", "https://[::1]/", "https://example.com/%E4%BD%A0", ""} {
		t.Run("valid "+value, func(t *testing.T) {
			if err := Validate(Config{SupportURL: value}); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, value := range []string{
		"javascript:alert(1)", "data:text/html,x", "//example.com/help", "/help", "https:///help", "https://",
		"https://user:pass@example.com/", "https://user@example.com", "https://@example.com", "https://example.com/\nhello",
		"https://example.com/%0ahello", "https://example.com/%250dhello", "https://example.com/%7f", "https://example.com/\u0085",
		"https://example.com/%C2%85", "https://example.com/ hello", `https://example.com\@evil.test/`, " https://example.com",
		"https://example.com:" + strings.Repeat("x", 2050),
	} {
		t.Run("invalid "+value[:min(len(value), 80)], func(t *testing.T) {
			if err := Validate(Config{SupportURL: value}); err == nil {
				t.Fatal("unsafe support URL accepted")
			}
		})
	}
	page, err := Render(Config{SupportURL: "https://example.com/help?a=1&b=2"}, nil, "error", 502, "trace", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), `href="https://example.com/help?a=1&amp;b=2"`) || !strings.Contains(string(page), `rel="noopener noreferrer"`) {
		t.Fatal("support link lacks safe escaping or relationship")
	}
}

func TestRenderEscapesVariables(t *testing.T) {
	payload := `<img src=x onerror="alert('x')">&{{challenge}}`
	c := Config{
		BrandName: payload, BlockTitle: payload, BlockMessage: payload, SupportText: payload,
		FooterText: payload, SupportURL: "https://example.com/?a=%22&b=%3C",
		BlockHTML: `<main>{{brand_name}}|{{title}}|{{message}}|{{trace_id}}|{{support_text}}|{{footer_text}}|{{status}}|{{accent_color}}<a href="{{support_url}}">help</a>{{challenge}}</main>`,
	}
	page, err := Render(c, nil, "block", 403, payload, "<script>evil()</script>")
	if err != nil {
		t.Fatal(err)
	}
	text := string(page)
	if strings.Contains(text, "<img") || strings.Contains(text, "<script>") || strings.Count(text, html.EscapeString(payload)) != 6 {
		t.Fatalf("variables were not escaped exactly once: %s", text)
	}
	if !strings.Contains(text, "|403|#087F68") {
		t.Fatal("missing safe scalar substitutions")
	}
	// Context-aware escaping also prevents an allowed text variable from
	// becoming an executable URL when the administrator places it in href.
	page, err = Render(Config{BrandName: "javascript:alert(1)", BlockHTML: `<a href="{{brand_name}}">{{brand_name}}</a>`}, nil, "block", 403, "", "")
	if err != nil || !strings.Contains(string(page), `href="#ZgotmplZ"`) {
		t.Fatalf("unsafe contextual URL: %s, %v", page, err)
	}
}

func TestDefaultsKindsAndStatuses(t *testing.T) {
	for _, kind := range []string{"block", "error", "challenge"} {
		for _, status := range []int{400, 403, 421, 429, 500, 502, 503, 504, 418} {
			t.Run(fmt.Sprintf("%s/%d", kind, status), func(t *testing.T) {
				page, err := Render(Config{}, nil, kind, status, `trace<one>`, `<button id="verify">验证</button><script nonce="n">verify()</script>`)
				if err != nil {
					t.Fatal(err)
				}
				text := string(page)
				for _, expected := range []string{"<!doctype html>", "FBI-WAF", "trace&lt;one&gt;", fmt.Sprintf("<span>%d</span>", status), "prefers-color-scheme:dark", "max-width:420px", `href="/"`, "--accent:#087F68"} {
					if !strings.Contains(text, expected) {
						t.Errorf("missing %q", expected)
					}
				}
				if strings.Contains(text, "onclick=") || strings.Contains(text, "{{.") || strings.Contains(text, "#ZgotmplZ") {
					t.Fatal("default page has broken templates or inline actions")
				}
				wantWidget := 0
				if kind == "challenge" {
					wantWidget = 1
				}
				if strings.Count(text, `<button id="verify">`) != wantWidget || strings.Count(text, `<script nonce="n">verify()</script>`) != wantWidget {
					t.Fatal("trusted challenge widget was dropped, escaped or duplicated")
				}
			})
		}
	}
	seen := map[string]bool{}
	for _, status := range []int{400, 421, 429, 500, 502, 503, 504} {
		page, err := Render(Config{}, nil, "error", status, "", "")
		if err != nil {
			t.Fatal(err)
		}
		start, end := strings.Index(string(page), "<title>"), strings.Index(string(page), "</title>")
		title := string(page)[start:end]
		if seen[title] {
			t.Fatalf("status %d lacks distinct safe default copy", status)
		}
		seen[title] = true
	}
}

func TestOverrideReplacesWholeTheme(t *testing.T) {
	global := Config{BrandName: "GLOBAL", BlockTitle: "GLOBAL TITLE", BlockHTML: "GLOBAL {{title}}"}
	page, err := Render(global, nil, "block", 403, "", "")
	if err != nil || string(page) != "GLOBAL GLOBAL TITLE" {
		t.Fatalf("nil override did not inherit global: %s, %v", page, err)
	}
	for _, override := range []Config{{}, {BrandName: "LOCAL"}} {
		page, err = Render(global, &override, "block", 403, "", "")
		if err != nil || strings.Contains(string(page), "GLOBAL") || !strings.Contains(string(page), "这次访问已被安全保护拦截") {
			t.Fatalf("non-nil override merged with global: %s, %v", page, err)
		}
	}
	// Invalid unused global configuration cannot break an independent site.
	page, err = Render(Config{AccentColor: "bad"}, &Config{}, "error", 500, "", "")
	if err != nil || len(page) == 0 {
		t.Fatalf("unused global configuration was validated: %v", err)
	}
}

func TestCustomChallengeAndRenderErrors(t *testing.T) {
	widget := `<form><button>Continue</button></form><script nonce="abc">run({x:"<&"})</script>`
	page, err := Render(Config{ChallengeHTML: "<main>{{title}} {{challenge}} {{trace_id}}</main>"}, nil, "challenge", 200, "<request>", widget)
	if err != nil || strings.Count(string(page), widget) != 1 || !strings.Contains(string(page), "&lt;request&gt;") {
		t.Fatalf("custom challenge failed: %s, %v", page, err)
	}
	for _, tt := range []struct {
		cfg    Config
		kind   string
		status int
	}{
		{Config{}, "unknown", 403}, {Config{}, "block", 0}, {Config{}, "error", 600},
		{Config{BlockHTML: "{{unknown}}"}, "block", 403},
		{Config{ChallengeHTML: "no widget"}, "error", 500},
		{Config{SupportURL: "javascript:alert(1)"}, "error", 500},
	} {
		if result, err := Render(tt.cfg, nil, tt.kind, tt.status, "", ""); err == nil || result != nil {
			t.Errorf("Render must return nil and error: %q, %v", result, err)
		}
	}
	// Callers can always render built-in fallback pages without a custom theme.
	if page, err := Render(Config{}, nil, "error", 500, "", ""); err != nil || len(page) == 0 {
		t.Fatalf("fallback failed: %v", err)
	}
}

func TestConfigJSONContract(t *testing.T) {
	empty, err := json.Marshal(Config{})
	if err != nil || string(empty) != "{}" {
		t.Fatalf("empty whole-theme override must remain {}: %s, %v", empty, err)
	}
	encoded, err := json.Marshal(Config{
		BrandName: "x", AccentColor: "x", SupportURL: "x", SupportText: "x", FooterText: "x",
		BlockTitle: "x", BlockMessage: "x", ErrorTitle: "x", ErrorMessage: "x", ChallengeTitle: "x",
		ChallengeMessage: "x", BlockHTML: "x", ErrorHTML: "x", ChallengeHTML: "x",
	})
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]string
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	want := []string{"brand_name", "accent_color", "support_url", "support_text", "footer_text", "block_title", "block_message", "error_title", "error_message", "challenge_title", "challenge_message", "block_html", "error_html", "challenge_html"}
	if len(fields) != len(want) {
		t.Fatalf("unexpected JSON contract: %s", encoded)
	}
	for _, key := range want {
		if _, ok := fields[key]; !ok {
			t.Errorf("missing JSON key %s", key)
		}
	}
}

func TestStarterHTMLTemplatesValidAndRenderable(t *testing.T) {
	cfg := Config{
		BrandName:     "SafeLine-Demo",
		AccentColor:   "#00B578",
		BlockHTML:     StarterHTML("block"),
		ErrorHTML:     StarterHTML("error"),
		ChallengeHTML: StarterHTML("challenge"),
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("StarterHTML failed Validate: %v", err)
	}
	for _, tc := range []struct {
		kind   string
		status int
	}{
		{"block", 403},
		{"error", 502},
		{"challenge", 429},
	} {
		out, err := Render(cfg, nil, tc.kind, tc.status, "trace-starter-1", `<div id="w">widget</div>`)
		if err != nil {
			t.Fatalf("Render(%s) failed: %v", tc.kind, err)
		}
		if !strings.Contains(string(out), "SafeLine-Demo") || !strings.Contains(string(out), "trace-starter-1") {
			t.Fatalf("Render(%s) missing expected values", tc.kind)
		}
		if tc.kind == "challenge" && !strings.Contains(string(out), `<div id="w">widget</div>`) {
			t.Fatalf("Render(challenge) dropped widget")
		}
	}
}
