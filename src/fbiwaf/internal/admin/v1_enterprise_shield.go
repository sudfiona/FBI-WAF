package admin

import (
	"fmt"
	"net/http"

	"fbiwaf/internal/apishield"
	"fbiwaf/internal/audit"
	"fbiwaf/internal/bot"
	"fbiwaf/internal/config"
)

type enterpriseShieldRuntime interface {
	APIShieldStats(siteID string) apishield.Stats
	BotRiskStats(siteID string) bot.RiskStats
}

// handleEnterpriseShield serves GET/PUT /api/v1/enterprise-shield for managing
// global API Shield (GraphQL/JWT/Schema/Shadow-API), Bot Risk & ATO Shield,
// Page Shield (Cookie Hardening/CSP/Magecart), Upload Guard, and Honeypots.
func (s *Server) handleEnterpriseShield(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, http.MethodGet, http.MethodPut) {
		return
	}
	if r.Method == http.MethodGet {
		cfg := s.rt.Config()
		var apiCfg apishield.Config
		if cfg.APIShield != nil {
			apiCfg = *cfg.APIShield
			// Redact HMAC secret on read so management API never leaks signing secrets.
			if apiCfg.JWTHMACSecret != "" {
				apiCfg.JWTHMACSecret = "***"
			}
		}
		var botCfg bot.RiskPolicy
		if cfg.BotRisk != nil {
			botCfg = *cfg.BotRisk
		}
		var pageCfg config.PageShieldConfig
		if cfg.PageShield != nil {
			pageCfg = *cfg.PageShield
		}
		var upCfg config.UploadGuardConfig
		if cfg.UploadGuard != nil {
			upCfg = *cfg.UploadGuard
		}
		var apiStats apishield.Stats
		var botStats bot.RiskStats
		if es, ok := s.rt.(enterpriseShieldRuntime); ok {
			apiStats = es.APIShieldStats("")
			botStats = es.BotRiskStats("")
		}
		v1JSON(w, 200, "ok", map[string]any{
			"api_shield":       apiCfg,
			"bot_risk":         botCfg,
			"page_shield":      pageCfg,
			"upload_guard":     upCfg,
			"honeypots":        cfg.ACL.Honeypots,
			"api_shield_stats": apiStats,
			"bot_risk_stats":   botStats,
		})
		return
	}

	var in struct {
		APIShield   *apishield.Config        `json:"api_shield,omitempty"`
		BotRisk     *bot.RiskPolicy          `json:"bot_risk,omitempty"`
		PageShield  *config.PageShieldConfig `json:"page_shield,omitempty"`
		UploadGuard *config.UploadGuardConfig `json:"upload_guard,omitempty"`
		Honeypots   []string                 `json:"honeypots,omitempty"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if in.APIShield != nil {
		if in.APIShield.GraphQLMaxDepth < 0 || in.APIShield.GraphQLMaxAliases < 0 ||
			in.APIShield.GraphQLMaxBatch < 0 || in.APIShield.MaxJSONDepth < 0 || in.APIShield.MaxJSONKeys < 0 {
			v1Error(w, 400, "API Shield 参数不能为负")
			return
		}
	}
	if in.BotRisk != nil {
		if in.BotRisk.ChallengeScore < 0 || in.BotRisk.ChallengeScore > 100 ||
			in.BotRisk.BlockScore < 0 || in.BotRisk.BlockScore > 100 {
			v1Error(w, 400, "Bot 风险分阈值必须在 0..100 之间")
			return
		}
	}
	err := s.mutate(func(c *config.Config) error {
		if in.APIShield != nil {
			cp := *in.APIShield
			// Preserve existing secret when UI sends redacted placeholder "***".
			if cp.JWTHMACSecret == "***" && c.APIShield != nil {
				cp.JWTHMACSecret = c.APIShield.JWTHMACSecret
			}
			c.APIShield = &cp
		}
		if in.BotRisk != nil {
			cp := *in.BotRisk
			c.BotRisk = &cp
		}
		if in.PageShield != nil {
			cp := *in.PageShield
			c.PageShield = &cp
		}
		if in.UploadGuard != nil {
			cp := *in.UploadGuard
			c.UploadGuard = &cp
		}
		if in.Honeypots != nil {
			c.ACL.Honeypots = append([]string(nil), in.Honeypots...)
		}
		return nil
	})
	if err == nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{
			Kind:   "management",
			Action: "enterprise_shield_update",
			Msg:    fmt.Sprintf("updated enterprise shield (api=%v bot=%v page=%v upload=%v)", in.APIShield != nil, in.BotRisk != nil, in.PageShield != nil, in.UploadGuard != nil),
		})
	}
	s.v1Mutation(w, err, map[string]string{"status": "saved"})
}
