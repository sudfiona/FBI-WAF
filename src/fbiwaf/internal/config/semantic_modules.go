package config

import (
	"fmt"
	"strings"
)

// SemanticModuleRule controls one of the 15 canonical 17C.9.1 semantic attack modules.
type SemanticModuleRule struct {
	Mode  string `json:"mode"`  // block|observe|off
	Level string `json:"level"` // low|medium|high
}

// SemanticModulesConfig configures global or per-site 17C.9 semantic analysis modules & preset template.
type SemanticModulesConfig struct {
	Template string                        `json:"template,omitempty"` // default|finance|internet|observe|high_defense|high_perf|custom
	Modules  map[string]SemanticModuleRule `json:"modules,omitempty"`
}

// CanonicalSemanticModules lists all 15 17C.9.1 semantic attack categories with display labels.
var CanonicalSemanticModules = []struct {
	ID           string
	Name         string
	DefaultMode  string
	DefaultLevel string
}{
	{"sqli", "SQL 注入", "block", "medium"},
	{"xss", "XSS 跨站脚本", "block", "medium"},
	{"rce", "代码 / 命令注入", "block", "high"},
	{"file_upload", "恶意文件上传", "block", "high"},
	{"lfi", "文件包含 (LFI/RFI)", "block", "high"},
	{"ssrf", "SSRF 服务端请求伪造", "block", "high"},
	{"deserialization", "反序列化攻击", "block", "high"},
	{"xxe", "XXE 外部实体注入", "block", "high"},
	{"csrf", "CSRF 跨站请求伪造", "observe", "medium"},
	{"crlf", "CRLF 响应拆分注入", "block", "medium"},
	{"ldap", "LDAP 注入", "block", "medium"},
	{"xpath", "XPath 注入", "block", "medium"},
	{"path_traversal", "路径遍历", "block", "high"},
	{"webshell", "Webshell 后门访问", "block", "high"},
	{"expr_injection", "表达式注入 (OGNL/SpEL/SSTI)", "block", "high"},
}

// SemanticPreset returns one of the 6 pre-built 17C.9.3 policy templates.
func SemanticPreset(name string) SemanticModulesConfig {
	tpl := strings.ToLower(strings.TrimSpace(name))
	if tpl == "" {
		tpl = "default"
	}
	mods := make(map[string]SemanticModuleRule, len(CanonicalSemanticModules))
	for _, m := range CanonicalSemanticModules {
		mode, level := m.DefaultMode, m.DefaultLevel
		switch tpl {
		case "finance", "high_defense":
			mode, level = "block", "high"
		case "internet":
			mode, level = m.DefaultMode, "medium"
		case "observe":
			mode, level = "observe", "medium"
		case "high_perf":
			mode, level = "block", "low"
			if m.ID == "csrf" || m.ID == "ldap" || m.ID == "xpath" {
				mode = "off"
			}
		}
		mods[m.ID] = SemanticModuleRule{Mode: mode, Level: level}
	}
	return SemanticModulesConfig{Template: tpl, Modules: mods}
}

// EffectiveSemanticModules merges overrides on top of the selected preset template.
func EffectiveSemanticModules(in *SemanticModulesConfig) SemanticModulesConfig {
	tpl := "default"
	if in != nil && strings.TrimSpace(in.Template) != "" {
		tpl = strings.ToLower(strings.TrimSpace(in.Template))
	}
	base := SemanticPreset(tpl)
	if in == nil {
		return base
	}
	for k, v := range in.Modules {
		id := strings.ToLower(strings.TrimSpace(k))
		if _, ok := base.Modules[id]; !ok {
			continue
		}
		cur := base.Modules[id]
		if m := strings.ToLower(strings.TrimSpace(v.Mode)); m != "" {
			cur.Mode = m
		}
		if l := strings.ToLower(strings.TrimSpace(v.Level)); l != "" {
			cur.Level = l
		}
		base.Modules[id] = cur
	}
	return base
}

// ValidateSemanticModules validates module IDs, modes, and levels.
func ValidateSemanticModules(cfg *SemanticModulesConfig) error {
	if cfg == nil {
		return nil
	}
	validIDs := make(map[string]bool, len(CanonicalSemanticModules))
	for _, m := range CanonicalSemanticModules {
		validIDs[m.ID] = true
	}
	for k, v := range cfg.Modules {
		id := strings.ToLower(strings.TrimSpace(k))
		if !validIDs[id] {
			return fmt.Errorf("semantic_modules: unknown module %q", k)
		}
		if m := strings.ToLower(strings.TrimSpace(v.Mode)); m != "" && m != "block" && m != "observe" && m != "off" {
			return fmt.Errorf("semantic_modules.%s.mode %q must be block, observe, or off", id, v.Mode)
		}
		if l := strings.ToLower(strings.TrimSpace(v.Level)); l != "" && l != "low" && l != "medium" && l != "high" {
			return fmt.Errorf("semantic_modules.%s.level %q must be low, medium, or high", id, v.Level)
		}
	}
	return nil
}
