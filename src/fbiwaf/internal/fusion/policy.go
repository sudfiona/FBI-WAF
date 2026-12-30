package fusion

import (
	"fmt"
	"math"
	"net/netip"
	"strings"
)

// Policy is a complete snapshot. Start from DefaultPolicy before applying a
// partial API update: zero AutoBanTTLSec intentionally disables automatic bans.
type Policy struct {
	DecisionProfile      string                    `json:"decision_profile,omitempty"`
	AdminMaxBanTTLSec    int64                     `json:"admin_max_ban_ttl_sec,omitempty"`
	EnableSemantic       bool                      `json:"enable_semantic"`
	EnableRuleEngine     bool                      `json:"enable_rule_engine"`
	EnableCMSHarden      bool                      `json:"enable_cms_harden"`
	EnableBotCC          bool                      `json:"enable_bot_cc"`
	EnableResponseDetect bool                      `json:"enable_response_detect"`
	EnableRASP           bool                      `json:"enable_rasp"`
	EnableHIPS           bool                      `json:"enable_hips"`
	SemanticMode         string                    `json:"semantic_mode"`
	GlobalWhitelistIP    []string                  `json:"global_whitelist_ip"`
	SiteWhitelistPath    []string                  `json:"site_whitelist_path"`
	ParameterWhitelist   []ParameterWhitelistEntry `json:"parameter_whitelist"`
	BlockThreshold       float64                   `json:"block_threshold"`
	ObserveThreshold     float64                   `json:"observe_threshold"`
	SingleBlockCut       float64                   `json:"single_block_cut"`
	AutoBanTTLSec        int64                     `json:"auto_ban_ttl_sec"`
	ObserveOnly          bool                      `json:"observe_only"`
	ModuleWeightMap      map[Source]float64        `json:"module_weight_map"`
	// Optional D3 protection: only low-confidence rule evidence is observed.
	ObserveLowConfidenceRules bool    `json:"observe_low_confidence_rules"`
	LowConfidenceCut          float64 `json:"low_confidence_cut"`
	Version                   string  `json:"version,omitempty"`
}

// The legacy profile uses sum(weight[source] * confidence), without
// renormalization. Its custom thresholds may exceed 1 when weights sum > 1.
// normalized-v1 instead uses explicit module scores and execution statuses;
// see PlanPolicy and mergeNormalized for the strict documented contract.

func DefaultPolicy() Policy {
	return Policy{
		EnableSemantic: true, EnableRuleEngine: true, EnableCMSHarden: true,
		EnableBotCC: true, EnableResponseDetect: true, EnableRASP: true, EnableHIPS: true,
		SemanticMode: "standard", BlockThreshold: .75, ObserveThreshold: .40,
		SingleBlockCut: .90, AutoBanTTLSec: 300, LowConfidenceCut: .60,
		ModuleWeightMap: map[Source]float64{ModuleSemanticEngine: .40, ModuleRuleEngine: .25, ModuleBotCC: .20, ModuleCMSHarden: .15},
	}
}

func finite(x float64) bool     { return !math.IsNaN(x) && !math.IsInf(x, 0) }
func confidence(x float64) bool { return finite(x) && x > 0 && x <= 1 }

func (p Policy) Validate() error {
	if p.DecisionProfile != "" && p.DecisionProfile != DecisionProfileNormalizedV1 {
		return fmt.Errorf("unknown decision_profile %q", p.DecisionProfile)
	}
	if p.DecisionProfile == DecisionProfileNormalizedV1 {
		if err := validateNormalizedPolicy(p); err != nil {
			return err
		}
	}
	if !finite(p.BlockThreshold) || !finite(p.ObserveThreshold) || p.ObserveThreshold < .20 || p.ObserveThreshold > .75 || p.BlockThreshold < .50 || p.BlockThreshold > 1.20 || p.BlockThreshold < p.ObserveThreshold {
		return fmt.Errorf("thresholds require 0.20 <= observe_threshold <= 0.75, 0.50 <= block_threshold <= 1.20 and observe_threshold <= block_threshold")
	}
	if !finite(p.SingleBlockCut) || p.SingleBlockCut < .80 || p.SingleBlockCut > .99 {
		return fmt.Errorf("single_block_cut must be in [0.80,0.99]")
	}
	if !finite(p.LowConfidenceCut) || p.LowConfidenceCut < 0 || p.LowConfidenceCut > 1 {
		return fmt.Errorf("low_confidence_cut must be in [0,1]")
	}
	if p.AutoBanTTLSec < 0 || p.AutoBanTTLSec > 86400 {
		return fmt.Errorf("auto_ban_ttl_sec must be between 0 and 86400")
	}
	if p.SemanticMode != "low" && p.SemanticMode != "standard" && p.SemanticMode != "high" {
		return fmt.Errorf("invalid semantic_mode")
	}
	for src, w := range p.ModuleWeightMap {
		if src < ModuleGateway || src > ModuleResponseScan || !finite(w) || w < 0 || w > 100 {
			return fmt.Errorf("invalid module weight for %d", src)
		}
	}
	for _, raw := range p.GlobalWhitelistIP {
		if _, err := parseNetwork(raw); err != nil {
			return fmt.Errorf("invalid whitelist IP %q", raw)
		}
	}
	for _, path := range p.SiteWhitelistPath {
		if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#\r\n\x00") {
			return fmt.Errorf("invalid whitelist path %q", path)
		}
	}
	if len(p.ParameterWhitelist) > 1000 {
		return fmt.Errorf("parameter whitelist capacity exceeded (1000)")
	}
	for _, entry := range p.ParameterWhitelist {
		if err := entry.Validate(); err != nil {
			return err
		}
	}
	return nil
}

func (p Policy) Clone() Policy {
	p.GlobalWhitelistIP = append([]string(nil), p.GlobalWhitelistIP...)
	p.SiteWhitelistPath = append([]string(nil), p.SiteWhitelistPath...)
	p.ParameterWhitelist = append([]ParameterWhitelistEntry(nil), p.ParameterWhitelist...)
	for i := range p.ParameterWhitelist {
		p.ParameterWhitelist[i].Parameters = cloneMap(p.ParameterWhitelist[i].Parameters)
	}
	m := make(map[Source]float64, len(p.ModuleWeightMap))
	for k, v := range p.ModuleWeightMap {
		m[k] = v
	}
	p.ModuleWeightMap = m
	return p
}

func (p Policy) Enabled(src Source) bool {
	switch src {
	case ModuleGateway:
		return true
	case ModuleRuleEngine:
		return p.EnableRuleEngine
	case ModuleSemanticEngine:
		return p.EnableSemantic
	case ModuleCMSHarden:
		return p.EnableCMSHarden
	case ModuleBotCC:
		return p.EnableBotCC
	case ModuleRASP:
		return p.EnableRASP
	case ModuleHIPS:
		return p.EnableHIPS
	case ModuleResponseScan:
		return p.EnableResponseDetect
	}
	return false
}

func parseNetwork(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if a, err := netip.ParseAddr(raw); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(raw)
	return p.Masked(), err
}

func whitelist(c HTTPContext, p Policy) bool {
	if a, err := netip.ParseAddr(c.ClientIP); err == nil {
		for _, raw := range p.GlobalWhitelistIP {
			if n, e := parseNetwork(raw); e == nil && n.Contains(a.Unmap()) {
				return true
			}
		}
	}
	path := c.RawPath
	if path == "" {
		path = strings.SplitN(c.URI, "?", 2)[0]
	}
	for _, allowed := range p.SiteWhitelistPath {
		if path == allowed {
			return true
		}
	}
	return parameterWhitelist(c, p.ParameterWhitelist)
}
