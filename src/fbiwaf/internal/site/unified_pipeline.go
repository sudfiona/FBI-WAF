package site

import (
	"net/http"
	"strconv"
	"strings"

	"fbiwaf/internal/autoevolve"
	"fbiwaf/internal/baseline"
	"fbiwaf/internal/bot"
	"fbiwaf/internal/cmsprofile"
	"fbiwaf/internal/config"
	"fbiwaf/internal/geoip"
	"fbiwaf/internal/policyir"
	"fbiwaf/internal/semantic"
	"fbiwaf/internal/tx"
	"fbiwaf/internal/zeroday"
)

// PolicyIR exposes the live RCU PolicyIR store to the control plane.
func (r *Runtime) PolicyIR() *policyir.Store { return r.policyIR }

// CMSProfiles exposes the live 26+ CMS/OA/Middleware profile registry.
func (r *Runtime) CMSProfiles() *cmsprofile.Registry { return r.cms }

// GeoIP exposes the live offline GeoIP/IDC engine.
func (r *Runtime) GeoIP() *geoip.Engine { return r.geo }

// SpiderVerifier exposes the live Fake-Spider rDNS verifier.
func (r *Runtime) SpiderVerifier() *bot.SpiderVerifier { return r.spider }

// TamperRestore exposes the bounded trusted-copy restore cache.
func (r *Runtime) TamperRestore() *TamperRestoreStore { return r.tamperRestore }

// Baseline exposes the live Phase 4 statistical baseline & RASP correlation engine.
func (r *Runtime) Baseline() *baseline.Engine { return r.baselineEng }

// AutoEvolve exposes the live all-defense self-learning & self-iteration engine.
func (r *Runtime) AutoEvolve() *autoevolve.Engine { return r.autoEvolve }

// ZeroDay exposes the live 6-layer signature-independent 0day defense shield.
func (r *Runtime) ZeroDay() *zeroday.Shield { return r.zeroDay }

func (r *Runtime) recompilePolicyIR(cfg *config.Config, reason string) {
	if r.policyIR == nil || cfg == nil {
		return
	}
	var activeRules, gatedRules int
	if r.engine != nil {
		st := r.engine.Stats()
		activeRules = st.Rules
		gatedRules = st.Gated
	}
	cmsCount := 0
	if r.cms != nil {
		cmsCount = r.cms.EnabledCount()
	}
	_, _ = r.policyIR.CompileAndSwap(policyir.CompileInput{
		Config:          cfg,
		ActiveRules:     activeRules,
		GatedRules:      gatedRules,
		SemanticPacks:   len(semantic.ActivePacks()),
		EnabledCMSCount: cmsCount,
		Reason:          reason,
	})
}

// evaluateUnifiedGuards executes internalized data-plane controls on the live
// request hot path (shared by both standard and fusion execution paths):
//  1. Offline GeoIP & Cloud/IDC access control (BT-WAF)
//  2. Fake-Spider rDNS + forward confirmation (BT-WAF)
//  3. 26+ CMS / Domestic OA / Middleware virtual patches (BT-WAF + SafeLine)
//
// Returns true when the response has already been written and the pipeline should stop.
func (r *Runtime) evaluateUnifiedGuards(w http.ResponseWriter, req *http.Request, s *Site, t *tx.Transaction, enforce bool, finish func(int, string)) bool {
	// 1) Offline GeoIP & Cloud/IDC evaluation
	if r.geo != nil && t.RemoteIP.IsValid() {
		dec := r.geo.Evaluate(t.RemoteIP)
		if t.GetTX("geo_country") == "" && dec.Info.Country != "" && dec.Info.Country != "UNKNOWN" {
			t.SetTX("geo_country", dec.Info.Country)
		}
		if dec.Info.IsIDC {
			t.SetTX("geo_idc", "1")
		}
		if dec.Blocked {
			ruleID := "geoip/region_block"
			if dec.Info.IsIDC && strings.Contains(dec.Reason, "IDC") {
				ruleID = "geoip/idc_block"
			}
			t.AddFinding(tx.Finding{
				Phase: 1, RuleID: ruleID, Type: "geoip",
				Severity: "HIGH", Score: 7,
				Message: dec.Reason, Variable: "client_ip", Evidence: t.RemoteIP.String(),
				File: "geoip",
			})
			t.RuleID = ruleID
			t.Msg = dec.Reason
			if enforce {
				switch strings.ToLower(dec.Action) {
				case "observe":
					// audit-only
				case "challenge":
					r.serveChallengePage(w, req, t)
					finish(http.StatusTooManyRequests, "challenge")
					return true
				default:
					t.Action = "deny"
					t.Status = http.StatusForbidden
					finish(http.StatusForbidden, "deny")
					r.blockResponse(w, req, s, http.StatusForbidden, dec.Reason)
					return true
				}
			}
		}
	}

	// 2) Fake-Spider rDNS verification (with spider pool cache)
	if r.spider != nil && t.RemoteIP.IsValid() {
		res, spiderName := r.spider.Verify(req.Context(), t.RemoteIP, req.UserAgent())
		switch res {
		case bot.SpiderVerified:
			t.SetTX("verified_good_bot", spiderName)
		case bot.SpiderFake:
			msg := "检测到伪造搜索引擎爬虫 (rDNS 校验失败): " + spiderName
			t.AddFinding(tx.Finding{
				Phase: 1, RuleID: "bot/fake_spider", Type: "bot",
				Severity: "HIGH", Score: 8,
				Message: msg, Variable: "User-Agent", Evidence: req.UserAgent(),
				File: "bot_spider",
			})
			t.RuleID = "bot/fake_spider"
			t.Msg = msg
			pol := r.spider.Policy()
			if enforce {
				switch strings.ToLower(pol.Action) {
				case "observe":
					// audit-only
				case "challenge":
					r.serveChallengePage(w, req, t)
					finish(http.StatusTooManyRequests, "challenge")
					return true
				default:
					t.Action = "deny"
					t.Status = http.StatusForbidden
					finish(http.StatusForbidden, "deny")
					r.blockResponse(w, req, s, http.StatusForbidden, msg)
					return true
				}
			}
		}
	}

	// 3) 26+ CMS / OA / Middleware virtual patch profiles
	if r.cms != nil {
		if m := r.cms.Evaluate(req.URL.Path, s.Cfg.CMSProfiles); m != nil {
			ruleID := "cms/" + m.ProfileID
			t.AddFinding(tx.Finding{
				Phase: 1, RuleID: ruleID, Type: "cms",
				Severity: "CRITICAL", Score: 9,
				Message: m.ProfileName + ": " + m.Reason,
				Variable: "request_uri", Evidence: m.Path,
				File: "cmsprofile",
			})
			t.RuleID = ruleID
			t.Msg = m.ProfileName + ": " + m.Reason
			if enforce {
				t.Action = "deny"
				t.Status = http.StatusForbidden
				finish(http.StatusForbidden, "deny")
				r.blockResponse(w, req, s, http.StatusForbidden, t.Msg)
				return true
			}
		}
	}

	// 4) All-Defense Self-Learning & Self-Iteration live immunity rules
	if r.autoEvolve != nil {
		bodyStr := ""
		if len(t.Body) > 0 && len(t.Body) <= 16384 {
			bodyStr = string(t.Body)
		}
		if mr := r.autoEvolve.MatchRequest(s.Cfg.ID, req.URL.Path, req.URL.RawQuery, bodyStr, req.UserAgent()); mr.Matched {
			ruleID := "autoevolve/" + string(mr.Domain) + "/" + mr.ArtifactID
			t.AddFinding(tx.Finding{
				Phase: 1, RuleID: ruleID, Type: mr.AttackType,
				Severity: "HIGH", Score: 9,
				Message: mr.Reason, Variable: "autoevolve", Evidence: mr.ArtifactID,
				File: "autoevolve",
			})
			t.RuleID = ruleID
			t.Msg = mr.Reason
			if enforce {
				if mr.Action == "challenge" {
					r.serveChallengePage(w, req, t)
					finish(http.StatusTooManyRequests, "challenge")
					return true
				}
				t.Action = "deny"
				t.Status = http.StatusForbidden
				finish(http.StatusForbidden, "deny")
				r.blockResponse(w, req, s, http.StatusForbidden, mr.Reason)
				return true
			}
		}
	}

	// 5) 6-Layer Signature-Independent 0day Defense Shield (CVE-Agnostic)
	if r.zeroDay != nil {
		zv := r.zeroDay.EvaluateInbound(req, t.Body)
		if zv.Blocked || zv.Observed {
			for _, f := range zv.Findings {
				t.AddFinding(tx.Finding{
					Phase: 1, RuleID: f.RuleID, Type: "zeroday_" + f.Layer,
					Severity: f.Severity, Score: f.Score,
					Message: f.Reason, Variable: f.Layer, Evidence: f.Evidence,
					File: "zeroday",
				})
			}
			top := zv.Findings[0]
			t.RuleID = top.RuleID
			t.Msg = top.Reason
			if zv.Blocked && enforce {
				t.Action = "deny"
				t.Status = http.StatusForbidden
				finish(http.StatusForbidden, "deny")
				r.blockResponse(w, req, s, http.StatusForbidden, top.Reason)
				return true
			}
		}
	}

	return false
}

// tryTamperAutoRestore serves the approved trusted copy with HTTP 200 OK
// when a site has TamperAutoRestore enabled and a cached snapshot exists.
func (r *Runtime) tryTamperAutoRestore(w http.ResponseWriter, resp *http.Response, s *Site, t *tx.Transaction, path string, finish func(int, string)) bool {
	if !s.Cfg.TamperAutoRestore || r.tamperRestore == nil {
		return false
	}
	copyData, ok := r.tamperRestore.Lookup(s.Cfg.ID, path)
	if !ok || len(copyData.Body) == 0 {
		return false
	}
	t.RuleID = "tamper/auto_restore"
	t.Msg = "检测到静态响应篡改，已自动回填可信基线副本"
	t.SetTX("tamper_restored", "1")
	finish(http.StatusOK, "tamper_restored")

	writeHeaders(w, resp.Header, s, r.Config())
	for _, key := range []string{
		"Content-Length", "Content-Encoding", "ETag", "Last-Modified",
		"Content-MD5", "Digest", "Content-Digest", "Repr-Digest",
		"Content-Range", "Accept-Ranges",
	} {
		w.Header().Del(key)
	}
	ct := copyData.ContentType
	if ct == "" {
		ct = resp.Header.Get("Content-Type")
	}
	if ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(copyData.Body)))
	w.Header().Set("X-Trace-ID", t.ID)
	w.Header().Set("X-FBI-Tamper", "restored")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(copyData.Body)
	return true
}
