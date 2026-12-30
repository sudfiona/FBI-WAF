package config

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// AIProviderConfig configures user-supplied OpenAI-compatible inference integration (Chapter 7.3 & 7.4).
// Note: APIKey is NEVER serialized into config.json; it is stored in a dedicated mode-0600 secret file.
type AIProviderConfig struct {
	Enabled              bool     `json:"enabled"`
	BaseURL              string   `json:"base_url"`
	Organization         string   `json:"organization,omitempty"`
	Project              string   `json:"project,omitempty"`
	DefaultModel         string            `json:"default_model,omitempty"`
	TaskModels           map[string]string `json:"task_models,omitempty"`
	CustomPrompts        map[string]string `json:"custom_prompts,omitempty"`
	PromptVersion        string            `json:"prompt_version,omitempty"`
	OutputSchema         string   `json:"output_schema,omitempty"`
	AllowedScopes        []string `json:"allowed_scopes,omitempty"`
	TimeoutSec           int      `json:"timeout_sec,omitempty"`
	MaxTokens            int      `json:"max_tokens,omitempty"`
	MaxConcurrency       int      `json:"max_concurrency,omitempty"`
	DailyTaskLimit       int      `json:"daily_task_limit,omitempty"`
	DailyBudgetUSD       float64  `json:"daily_budget_usd,omitempty"`
	AutoApply            bool     `json:"auto_apply"`            // Always forced false per 7.3/7.4
	RequireApproval      bool     `json:"require_approval"`      // Always forced true per 7.3/7.4
	RedactBeforeSend     bool     `json:"redact_before_send"`    // Always forced true per 7.3/7.4
	AllowPrivateEndpoint bool     `json:"allow_private_endpoint"`
	KeyFingerprint       string   `json:"key_fingerprint,omitempty"`
	KeyConfigured        bool     `json:"key_configured,omitempty"`
}

// DefaultAIProviderConfig returns the conservative Chapter 7.3 baseline.
func DefaultAIProviderConfig() AIProviderConfig {
	return AIProviderConfig{
		Enabled:              false,
		BaseURL:              "https://api.openai.com/v1",
		PromptVersion:        "v1.0-strict-defensive",
		OutputSchema:         "fbiwaf.ai.advisory.v1",
		AllowedScopes:        []string{"alert_fp_analysis", "rule_regression", "threshold_tuning", "bot_cc_tuning", "cms_patch", "docs_runbook", "code_dep_candidate", "load_drift_report", "semantic_prompt_eval"},
		TimeoutSec:           30,
		MaxTokens:            1024,
		MaxConcurrency:       2,
		DailyTaskLimit:       100,
		DailyBudgetUSD:       10.0,
		AutoApply:            false,
		RequireApproval:      true,
		RedactBeforeSend:     true,
		AllowPrivateEndpoint: false,
	}
}

// ValidateAIEndpoint enforces Chapter 7.4 endpoint security (HTTPS for public, cloud metadata always blocked).
func ValidateAIEndpoint(rawURL string, allowPrivate bool) (*url.URL, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, fmt.Errorf("base URL 不能为空")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("base URL 格式无效")
	}
	scheme := strings.ToLower(u.Scheme)
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("base URL 缺少主机名")
	}
	// Always block cloud metadata addresses (AWS IPv4/IPv6 IMDS, GCP, Alibaba Cloud)
	lowHost := strings.ToLower(host)
	if lowHost == "169.254.169.254" || lowHost == "100.100.100.200" || lowHost == "fd00:ec2::254" ||
		lowHost == "metadata.google.internal" || lowHost == "metadata.goog" || strings.HasPrefix(lowHost, "169.254.") {
		return nil, fmt.Errorf("安全策略禁止访问云元数据地址 (%s)", host)
	}

	isPrivate := lowHost == "localhost" || strings.HasSuffix(lowHost, ".local")
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			isPrivate = true
		}
		if ip.IsLinkLocalUnicast() {
			return nil, fmt.Errorf("安全策略禁止访问链路本地/元数据地址 (%s)", host)
		}
	}
	if isPrivate {
		if !allowPrivate {
			return nil, fmt.Errorf("默认禁止访问本地/私网推理端点 (%s)，请先显式开启「允许本地/私网端点」开关", host)
		}
		if scheme != "http" && scheme != "https" {
			return nil, fmt.Errorf("仅支持 http 或 https 协议")
		}
		return u, nil
	}
	if scheme != "https" {
		return nil, fmt.Errorf("公网推理端点必须强制使用 HTTPS 协议")
	}
	return u, nil
}
