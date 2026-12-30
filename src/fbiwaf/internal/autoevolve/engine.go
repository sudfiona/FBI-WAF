package autoevolve

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fbiwaf/internal/semantic"
)

// Domain identifies which defense subsystem an evolution artifact upgrades.
type Domain string

const (
	DomainSemantic       Domain = "semantic"        // 语义分析热更特征包
	DomainRulesCRS       Domain = "rules_crs"       // SecLang / CRS 虚拟补丁规则
	DomainCCBot          Domain = "cc_bot"          // CC / 频控 / Bot UA 与路径限频
	DomainCMSUpload      Domain = "cms_upload"      // CMS / OA 敏感路径与上传补丁
	DomainResponseDLP    Domain = "response_dlp"    // 响应侧泄露与防篡改特征
	DomainBaselineFusion Domain = "baseline_fusion" // 行为基线与融合权重调优
	DomainRuntimeImmune  Domain = "runtime_immune"  // RASP / HIPS 绕过免疫联动
)

// AllDomains lists every self-iterating defense domain in deterministic order.
var AllDomains = []Domain{
	DomainSemantic,
	DomainRulesCRS,
	DomainCCBot,
	DomainCMSUpload,
	DomainResponseDLP,
	DomainBaselineFusion,
	DomainRuntimeImmune,
}

// Config controls the all-defense self-learning and self-iteration loop.
type Config struct {
	Enabled                bool     `json:"enabled"`
	Mode                   string   `json:"mode"` // auto | semi_auto
	EnabledDomains         []Domain `json:"enabled_domains"`
	MinAttackClusterToRule int      `json:"min_attack_cluster_to_rule"` // repeated attacks before auto-hardening
	BypassImmediateLearn   bool     `json:"bypass_immediate_learn"`     // bypasses synthesize immediately on 1st hit
	MaxActiveArtifacts     int      `json:"max_active_artifacts"`
	ArtifactTTLHours       int      `json:"artifact_ttl_hours"`
	RequireZeroBenignFP    bool     `json:"require_zero_benign_fp"`
}

// DefaultConfig returns production-safe self-evolution defaults.
func DefaultConfig() Config {
	return Config{
		Enabled:                true,
		Mode:                   "auto",
		EnabledDomains:         append([]Domain(nil), AllDomains...),
		MinAttackClusterToRule: 3,
		BypassImmediateLearn:   true,
		MaxActiveArtifacts:     512,
		ArtifactTTLHours:       168, // 7 days auto-decay unless reinforced
		RequireZeroBenignFP:    true,
	}
}

// Incident captures an observed attack or a bypassed/missed attack fed into learning.
type Incident struct {
	ID          string    `json:"id"`
	Kind        string    `json:"kind"`   // attack_observed | bypass_detected | rasp_caught | response_leak
	Source      string    `json:"source"` // gateway | rasp | hips | operator | tamper
	SiteID      string    `json:"site_id"`
	ClientIP    string    `json:"client_ip,omitempty"`
	Method      string    `json:"method,omitempty"`
	Path        string    `json:"path,omitempty"`
	Query       string    `json:"query,omitempty"`
	UserAgent   string    `json:"user_agent,omitempty"`
	Payload     string    `json:"payload,omitempty"`
	AttackType  string    `json:"attack_type,omitempty"`
	TraceID     string    `json:"trace_id,omitempty"`
	BypassNote  string    `json:"bypass_note,omitempty"`
	OccurredAt  time.Time `json:"occurred_at"`
	Learned     bool      `json:"learned"`
	ArtifactIDs []string  `json:"artifact_ids,omitempty"`
}

// SandboxResult records the zero-FP regression verification before activation.
type SandboxResult struct {
	Passed        bool   `json:"passed"`
	CatchesTarget bool   `json:"catches_target"`
	BenignTested  int    `json:"benign_tested"`
	BenignFPCount int    `json:"benign_fp_count"`
	Summary       string `json:"summary"`
}

// Artifact is one concrete self-generated defense upgrade targeting a specific domain.
type Artifact struct {
	ID            string        `json:"id"`
	Generation    uint64        `json:"generation"`
	Domain        Domain        `json:"domain"`
	Status        string        `json:"status"` // active | pending_review | rejected | rolled_back | expired
	Title         string        `json:"title"`
	Reason        string        `json:"reason"`
	SourceKind    string        `json:"source_kind"` // bypass_detected | attack_observed | rasp_caught
	IncidentID    string        `json:"incident_id"`
	SiteID        string        `json:"site_id,omitempty"`
	AttackType    string        `json:"attack_type"`
	TokenMarker   string        `json:"token_marker,omitempty"`   // semantic / response literal marker
	PatternExpr   string        `json:"pattern_expr,omitempty"`   // RE2 linear-time regex
	SecLangRule   string        `json:"seclang_rule,omitempty"`   // synthesized SecRule representation
	TargetPath    string        `json:"target_path,omitempty"`    // CMS / CC hardened path
	TargetUA      string        `json:"target_ua,omitempty"`      // Bot UA signature
	WeightDelta   float64       `json:"weight_delta,omitempty"`   // bounded fusion weight adjustment
	HitCount      int64         `json:"hit_count"`                // live runtime blocks by this learned artifact
	Sandbox       SandboxResult `json:"sandbox"`
	CreatedAt     time.Time     `json:"created_at"`
	ExpiresAt     time.Time     `json:"expires_at"`
}

// GenerationRecord records an atomic evolution milestone for rollback.
type GenerationRecord struct {
	Generation   uint64    `json:"generation"`
	Trigger      string    `json:"trigger"`
	ActiveCount  int       `json:"active_count"`
	ArtifactIDs  []string  `json:"artifact_ids"`
	CreatedAt    time.Time `json:"created_at"`
}

// MatchResult describes a live data-plane block/hit produced by a learned artifact.
type MatchResult struct {
	Matched    bool   `json:"matched"`
	ArtifactID string `json:"artifact_id"`
	Domain     Domain `json:"domain"`
	AttackType string `json:"attack_type"`
	Reason     string `json:"reason"`
	Action     string `json:"action"` // block | challenge | observe
}

type compiledArtifact struct {
	meta    Artifact
	re      *regexp.Regexp
	lowMark string
	lowPath string
	lowUA   string
}

type activeSnapshot struct {
	generation uint64
	items      []compiledArtifact
}

// Engine is the unified All-Defense Self-Learning & Self-Iteration kernel.
type Engine struct {
	mu             sync.RWMutex
	cfg            Config
	generation     uint64
	incidents      []Incident
	artifacts      []*Artifact
	byID           map[string]*Artifact
	byFingerprint  map[string]*Artifact
	attackClusters map[string]int
	history        []GenerationRecord
	benignCorpus   []string
	snap           atomic.Pointer[activeSnapshot]
	nowFn          func() time.Time
}

const (
	maxIncidents = 512
	maxHistory   = 64
)

// NewEngine initializes the unified self-iteration engine with a built-in benign
// regression corpus to enforce zero-false-positive evolution.
func NewEngine(cfg Config) *Engine {
	cfg = normalizeCfg(cfg)
	e := &Engine{
		cfg:            cfg,
		byID:           make(map[string]*Artifact),
		byFingerprint:  make(map[string]*Artifact),
		attackClusters: make(map[string]int),
		benignCorpus:   defaultBenignCorpus(),
		nowFn:          time.Now,
	}
	e.snap.Store(&activeSnapshot{})
	return e
}

func normalizeCfg(c Config) Config {
	if c.Mode != "auto" && c.Mode != "semi_auto" {
		c.Mode = "auto"
	}
	if len(c.EnabledDomains) == 0 {
		c.EnabledDomains = append([]Domain(nil), AllDomains...)
	}
	if c.MinAttackClusterToRule <= 0 {
		c.MinAttackClusterToRule = 3
	}
	if c.MaxActiveArtifacts <= 0 || c.MaxActiveArtifacts > 2048 {
		c.MaxActiveArtifacts = 512
	}
	if c.ArtifactTTLHours <= 0 {
		c.ArtifactTTLHours = 168
	}
	return c
}

// Config returns a copy of the active self-evolution configuration.
func (e *Engine) Config() Config {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cp := e.cfg
	cp.EnabledDomains = append([]Domain(nil), e.cfg.EnabledDomains...)
	return cp
}

// SetConfig updates self-evolution controls at runtime.
func (e *Engine) SetConfig(c Config) Config {
	c = normalizeCfg(c)
	e.mu.Lock()
	e.cfg = c
	e.mu.Unlock()
	return c
}

func (e *Engine) domainEnabledLocked(d Domain) bool {
	for _, x := range e.cfg.EnabledDomains {
		if x == d {
			return true
		}
	}
	return false
}

// IngestIncident feeds either an observed attack or a bypassed/missed attack into
// the self-learning pipeline and synthesizes validated defense upgrades across all
// relevant domains.
func (e *Engine) IngestIncident(inc Incident) (Incident, []Artifact) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFn().UTC()
	if inc.ID == "" {
		inc.ID = "inc_" + shortHex(5)
	}
	if inc.OccurredAt.IsZero() {
		inc.OccurredAt = now
	}
	if inc.Kind == "" {
		inc.Kind = "attack_observed"
	}
	if inc.AttackType == "" {
		inc.AttackType = "generic_evasion"
	}

	var created []Artifact
	if e.cfg.Enabled {
		isBypass := inc.Kind == "bypass_detected" || inc.Kind == "rasp_caught" || inc.Kind == "response_leak"
		clusterKey := strings.ToLower(inc.SiteID + "|" + inc.AttackType + "|" + inc.Path + "|" + extractCandidateToken(inc))
		e.attackClusters[clusterKey]++
		shouldSynthesize := (isBypass && e.cfg.BypassImmediateLearn) || e.attackClusters[clusterKey] >= e.cfg.MinAttackClusterToRule

		if shouldSynthesize {
			candidates := e.synthesizeCandidatesLocked(inc, now)
			activatedAny := false
			for _, cand := range candidates {
				fp := artifactFingerprint(cand)
				if prev, exists := e.byFingerprint[fp]; exists && (prev.Status == "active" || prev.Status == "pending_review") {
					// Reinforce TTL of existing learned artifact instead of duplicating
					prev.ExpiresAt = now.Add(time.Duration(e.cfg.ArtifactTTLHours) * time.Hour)
					inc.ArtifactIDs = append(inc.ArtifactIDs, prev.ID)
					continue
				}
				cand.Sandbox = e.runSandboxGateLocked(cand, inc)
				if !cand.Sandbox.Passed {
					cand.Status = "rejected"
					cand.Reason += " [沙箱未通过: " + cand.Sandbox.Summary + "]"
				} else if e.cfg.Mode == "auto" {
					cand.Status = "active"
					activatedAny = true
				} else {
					cand.Status = "pending_review"
				}
				e.generation++
				cand.Generation = e.generation
				cp := cand
				e.artifacts = append(e.artifacts, &cp)
				e.byID[cp.ID] = &cp
				e.byFingerprint[fp] = &cp
				inc.ArtifactIDs = append(inc.ArtifactIDs, cp.ID)
				created = append(created, cp)
			}
			if len(created) > 0 {
				inc.Learned = true
			}
			if activatedAny {
				e.rebuildActiveSnapshotLocked("incident:" + inc.Kind + ":" + inc.AttackType)
			}
		}
	}

	e.incidents = append(e.incidents, inc)
	if len(e.incidents) > maxIncidents {
		e.incidents = e.incidents[len(e.incidents)-maxIncidents:]
	}
	return inc, created
}

// ApproveArtifact promotes a pending_review candidate into active live defense.
func (e *Engine) ApproveArtifact(id string) (*Artifact, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	a, ok := e.byID[id]
	if !ok {
		return nil, errors.New("迭代产物不存在")
	}
	if a.Status != "pending_review" {
		return nil, errors.New("仅待审核状态的迭代产物可发布")
	}
	if e.cfg.RequireZeroBenignFP && !a.Sandbox.Passed {
		return nil, errors.New("该产物未通过零误报沙箱门禁，禁止发布")
	}
	a.Status = "active"
	e.generation++
	a.Generation = e.generation
	e.rebuildActiveSnapshotLocked("approve:" + id)
	cp := *a
	return &cp, nil
}

// RejectArtifact marks a pending_review candidate as rejected.
func (e *Engine) RejectArtifact(id string) (*Artifact, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	a, ok := e.byID[id]
	if !ok {
		return nil, errors.New("迭代产物不存在")
	}
	a.Status = "rejected"
	cp := *a
	return &cp, nil
}

// RollbackArtifact disables a specific active learned artifact and rebuilds snapshots.
func (e *Engine) RollbackArtifact(id string) (*Artifact, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	a, ok := e.byID[id]
	if !ok {
		return nil, errors.New("迭代产物不存在")
	}
	a.Status = "rolled_back"
	e.generation++
	e.rebuildActiveSnapshotLocked("rollback_artifact:" + id)
	cp := *a
	return &cp, nil
}

// RollbackToGeneration reverts all artifacts created after targetGen to rolled_back.
func (e *Engine) RollbackToGeneration(targetGen uint64) (GenerationRecord, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if targetGen > e.generation {
		return GenerationRecord{}, fmt.Errorf("目标代次 #%d 不存在", targetGen)
	}
	for _, a := range e.artifacts {
		if a.Generation > targetGen && a.Status == "active" {
			a.Status = "rolled_back"
		}
	}
	e.generation++
	e.rebuildActiveSnapshotLocked(fmt.Sprintf("rollback_to_gen_%d", targetGen))
	return e.history[len(e.history)-1], nil
}

// MatchRequest evaluates all active self-learned artifacts on the live inbound
// request hot path (lock-free RCU snapshot read).
func (e *Engine) MatchRequest(siteID, reqPath, rawQuery, body, ua string) MatchResult {
	snap := e.snap.Load()
	if snap == nil || len(snap.items) == 0 {
		return MatchResult{}
	}
	combined := reqPath + "?" + rawQuery + "\n" + body
	lowCombined := strings.ToLower(combined)
	lowPath := strings.ToLower(reqPath)
	lowUA := strings.ToLower(ua)

	for _, item := range snap.items {
		if item.meta.SiteID != "" && siteID != "" && item.meta.SiteID != siteID {
			continue
		}
		if item.meta.Domain == DomainResponseDLP || item.meta.Domain == DomainBaselineFusion {
			continue
		}
		hit := false
		switch item.meta.Domain {
		case DomainCMSUpload:
			if item.lowPath != "" && strings.HasPrefix(lowPath, item.lowPath) {
				hit = true
			}
		case DomainCCBot:
			if item.lowUA != "" && strings.Contains(lowUA, item.lowUA) {
				hit = true
			} else if item.lowPath != "" && item.lowMark != "" && strings.HasPrefix(lowPath, item.lowPath) && strings.Contains(lowCombined, item.lowMark) {
				hit = true
			}
		default:
			if item.lowMark != "" && strings.Contains(lowCombined, item.lowMark) {
				if item.re == nil || item.re.MatchString(combined) {
					hit = true
				}
			} else if item.re != nil && item.re.MatchString(combined) {
				hit = true
			}
		}
		if hit {
			e.bumpHit(item.meta.ID)
			action := "block"
			if item.meta.Domain == DomainCCBot {
				action = "challenge"
			}
			return MatchResult{
				Matched:    true,
				ArtifactID: item.meta.ID,
				Domain:     item.meta.Domain,
				AttackType: item.meta.AttackType,
				Reason:     fmt.Sprintf("自学习免疫规则 [%s/%s] 命中: %s", item.meta.Domain, item.meta.ID, item.meta.Title),
				Action:     action,
			}
		}
	}
	return MatchResult{}
}

// MatchResponse evaluates active self-learned response DLP/leak artifacts on outbound bodies.
func (e *Engine) MatchResponse(siteID string, body []byte) MatchResult {
	snap := e.snap.Load()
	if snap == nil || len(snap.items) == 0 || len(body) == 0 {
		return MatchResult{}
	}
	s := string(body)
	low := strings.ToLower(s)
	for _, item := range snap.items {
		if item.meta.Domain != DomainResponseDLP {
			continue
		}
		if item.meta.SiteID != "" && siteID != "" && item.meta.SiteID != siteID {
			continue
		}
		if item.lowMark != "" && strings.Contains(low, item.lowMark) {
			e.bumpHit(item.meta.ID)
			return MatchResult{
				Matched:    true,
				ArtifactID: item.meta.ID,
				Domain:     DomainResponseDLP,
				AttackType: item.meta.AttackType,
				Reason:     fmt.Sprintf("自学习响应外泄规则 [%s] 命中: %s", item.meta.ID, item.meta.Title),
				Action:     "block",
			}
		}
	}
	return MatchResult{}
}

func (e *Engine) bumpHit(id string) {
	e.mu.Lock()
	if a, ok := e.byID[id]; ok {
		a.HitCount++
	}
	e.mu.Unlock()
}

// Status returns a complete telemetry snapshot for the SafeLine Console UI.
func (e *Engine) Status() map[string]any {
	e.mu.RLock()
	defer e.mu.RUnlock()

	domainStats := map[Domain]map[string]int{}
	for _, d := range AllDomains {
		domainStats[d] = map[string]int{"active": 0, "pending": 0, "hits": 0}
	}
	arts := make([]Artifact, 0, len(e.artifacts))
	activeTotal, pendingTotal := 0, 0
	var totalHits int64
	for i := len(e.artifacts) - 1; i >= 0; i-- {
		a := *e.artifacts[i]
		arts = append(arts, a)
		if st, ok := domainStats[a.Domain]; ok {
			if a.Status == "active" {
				st["active"]++
				activeTotal++
			} else if a.Status == "pending_review" {
				st["pending"]++
				pendingTotal++
			}
			st["hits"] += int(a.HitCount)
		}
		totalHits += a.HitCount
	}
	incs := make([]Incident, 0, len(e.incidents))
	for i := len(e.incidents) - 1; i >= 0; i-- {
		incs = append(incs, e.incidents[i])
	}
	hist := make([]GenerationRecord, 0, len(e.history))
	for i := len(e.history) - 1; i >= 0; i-- {
		hist = append(hist, e.history[i])
	}

	return map[string]any{
		"config":            e.cfg,
		"generation":        e.generation,
		"active_artifacts":  activeTotal,
		"pending_artifacts": pendingTotal,
		"total_blocks":      totalHits,
		"incidents_count":   len(incs),
		"benign_corpus_len": len(e.benignCorpus),
		"domain_stats":      domainStats,
		"artifacts":         arts,
		"incidents":         incs,
		"history":           hist,
	}
}

// synthesizeCandidatesLocked turns an attack/bypass incident into multi-domain defense upgrades.
func (e *Engine) synthesizeCandidatesLocked(inc Incident, now time.Time) []Artifact {
	var out []Artifact
	exp := now.Add(time.Duration(e.cfg.ArtifactTTLHours) * time.Hour)
	tok := extractCandidateToken(inc)
	modID := semantic.CanonicalModuleID(inc.AttackType)
	if modID == "" {
		modID = "rce"
	}

	// 1) Semantic Engine hot-pack evolution (DomainSemantic)
	if e.domainEnabledLocked(DomainSemantic) && len(tok) >= 5 && inc.Kind != "response_leak" {
		pat := `(?i)` + regexp.QuoteMeta(tok)
		out = append(out, Artifact{
			ID:          "evo_sem_" + shortHex(4),
			Domain:      DomainSemantic,
			Title:       fmt.Sprintf("语义模块热更特征 [%s]", clipStr(tok, 32)),
			Reason:      fmt.Sprintf("从 %s 事件学习新增语义绕过特征，热注入语义分析模块 (%s)", inc.Kind, modID),
			SourceKind:  inc.Kind,
			IncidentID:  inc.ID,
			SiteID:      inc.SiteID,
			AttackType:  modID,
			TokenMarker: strings.ToLower(tok),
			PatternExpr: pat,
			CreatedAt:   now,
			ExpiresAt:   exp,
		})
	}

	// 2) SecLang / OWASP CRS Virtual Patch synthesis (DomainRulesCRS)
	if e.domainEnabledLocked(DomainRulesCRS) && len(tok) >= 5 && inc.Kind != "response_leak" {
		pat := `(?i)` + regexp.QuoteMeta(tok)
		secRule := fmt.Sprintf(`SecRule ARGS|REQUEST_URI|REQUEST_BODY "@rx %s" "id:98%04d,phase:2,deny,status:403,t:urlDecodeUni,msg:'AutoEvolve learned %s'"`,
			strings.ReplaceAll(pat, `"`, `\"`), (len(e.artifacts)+1)%9999, inc.AttackType)
		out = append(out, Artifact{
			ID:          "evo_crs_" + shortHex(4),
			Domain:      DomainRulesCRS,
			Title:       fmt.Sprintf("CRS 虚拟补丁规则 [%s]", clipStr(tok, 28)),
			Reason:      fmt.Sprintf("自动合成线性安全 SecLang 虚拟补丁防御 %s 绕过变体", inc.AttackType),
			SourceKind:  inc.Kind,
			IncidentID:  inc.ID,
			SiteID:      inc.SiteID,
			AttackType:  inc.AttackType,
			TokenMarker: strings.ToLower(tok),
			PatternExpr: pat,
			SecLangRule: secRule,
			CreatedAt:   now,
			ExpiresAt:   exp,
		})
	}

	// 3) CMS / Upload sensitive path hardening (DomainCMSUpload)
	if e.domainEnabledLocked(DomainCMSUpload) && isSuspiciousPath(inc.Path) {
		out = append(out, Artifact{
			ID:          "evo_cms_" + shortHex(4),
			Domain:      DomainCMSUpload,
			Title:       fmt.Sprintf("CMS 敏感入口动态封堵 [%s]", clipStr(inc.Path, 32)),
			Reason:      "从定向探测/绕过事件提取高危路径并写入动态 CMS 补丁集",
			SourceKind:  inc.Kind,
			IncidentID:  inc.ID,
			SiteID:      inc.SiteID,
			AttackType:  "cms_probe",
			TargetPath:  strings.ToLower(inc.Path),
			CreatedAt:   now,
			ExpiresAt:   exp,
		})
	}

	// 4) CC / Bot UA signature hardening (DomainCCBot)
	if e.domainEnabledLocked(DomainCCBot) && isSuspiciousBotUA(inc.UserAgent) {
		uaTok := extractUAToken(inc.UserAgent)
		if len(uaTok) >= 5 {
			out = append(out, Artifact{
				ID:         "evo_bot_" + shortHex(4),
				Domain:     DomainCCBot,
				Title:      fmt.Sprintf("恶意自动化 UA 挑战特征 [%s]", clipStr(uaTok, 28)),
				Reason:     "从自动化高频攻击/绕过流量提取异常客户端指纹并自动拉起挑战",
				SourceKind: inc.Kind,
				IncidentID: inc.ID,
				SiteID:     inc.SiteID,
				AttackType: "bot_evasion",
				TargetUA:   strings.ToLower(uaTok),
				CreatedAt:  now,
				ExpiresAt:  exp,
			})
		}
	}

	// 5) Response DLP / Outbound leak pattern (DomainResponseDLP)
	if e.domainEnabledLocked(DomainResponseDLP) && inc.Kind == "response_leak" && len(tok) >= 6 {
		out = append(out, Artifact{
			ID:          "evo_dlp_" + shortHex(4),
			Domain:      DomainResponseDLP,
			Title:       fmt.Sprintf("响应外泄自学习特征 [%s]", clipStr(tok, 28)),
			Reason:      "从出站敏感回显事件学习响应侧特征，防止后续敏感信息外泄",
			SourceKind:  inc.Kind,
			IncidentID:  inc.ID,
			SiteID:      inc.SiteID,
			AttackType:  "response_leak",
			TokenMarker: strings.ToLower(tok),
			CreatedAt:   now,
			ExpiresAt:   exp,
		})
	}

	// 6) RASP / HIPS Runtime Immunity vaccination (DomainRuntimeImmune)
	if e.domainEnabledLocked(DomainRuntimeImmune) && inc.Kind == "rasp_caught" && len(tok) >= 5 {
		out = append(out, Artifact{
			ID:          "evo_rasp_" + shortHex(4),
			Domain:      DomainRuntimeImmune,
			Title:       fmt.Sprintf("RASP 绕过反哺边界免疫 [%s]", clipStr(tok, 28)),
			Reason:      "应用运行时探针拦截绕过流量后，自动反哺网关边界实现首次即阻断",
			SourceKind:  inc.Kind,
			IncidentID:  inc.ID,
			SiteID:      inc.SiteID,
			AttackType:  inc.AttackType,
			TokenMarker: strings.ToLower(tok),
			PatternExpr: `(?i)` + regexp.QuoteMeta(tok),
			CreatedAt:   now,
			ExpiresAt:   exp,
		})
	}

	// 7) Fusion weight / Baseline sensitivity tightening (DomainBaselineFusion)
	if e.domainEnabledLocked(DomainBaselineFusion) && (inc.Kind == "bypass_detected" || inc.Kind == "rasp_caught") {
		out = append(out, Artifact{
			ID:          "evo_wgt_" + shortHex(4),
			Domain:      DomainBaselineFusion,
			Title:       fmt.Sprintf("融合权重微调建议 (%s +0.05)", modID),
			Reason:      "检测到该类攻击绕过边界，在安全硬边界内小幅提升对应模块裁决置信权重",
			SourceKind:  inc.Kind,
			IncidentID:  inc.ID,
			SiteID:      inc.SiteID,
			AttackType:  modID,
			WeightDelta: 0.05,
			CreatedAt:   now,
			ExpiresAt:   exp,
		})
	}

	return out
}

// runSandboxGateLocked validates that a synthesized candidate catches the target
// incident while triggering ZERO false positives on the benign regression corpus.
func (e *Engine) runSandboxGateLocked(cand Artifact, inc Incident) SandboxResult {
	res := SandboxResult{BenignTested: len(e.benignCorpus)}
	if cand.Domain == DomainBaselineFusion {
		res.CatchesTarget = true
		res.Passed = cand.WeightDelta > 0 && cand.WeightDelta <= 0.15
		res.Summary = "权重增量位于安全硬边界 (0, 0.15]"
		return res
	}

	var re *regexp.Regexp
	if cand.PatternExpr != "" {
		compiled, err := regexp.Compile(cand.PatternExpr)
		if err != nil {
			res.Summary = "正则编译失败: " + err.Error()
			return res
		}
		re = compiled
	}

	targetBlob := strings.ToLower(inc.Path + "?" + inc.Query + " " + inc.Payload + " " + inc.UserAgent)
	switch cand.Domain {
	case DomainCMSUpload:
		res.CatchesTarget = cand.TargetPath != "" && strings.Contains(strings.ToLower(inc.Path), cand.TargetPath)
	case DomainCCBot:
		res.CatchesTarget = cand.TargetUA != "" && strings.Contains(strings.ToLower(inc.UserAgent), cand.TargetUA)
	default:
		if cand.TokenMarker != "" {
			res.CatchesTarget = strings.Contains(targetBlob, cand.TokenMarker)
		} else if re != nil {
			res.CatchesTarget = re.MatchString(targetBlob)
		}
	}

	for _, benign := range e.benignCorpus {
		lb := strings.ToLower(benign)
		fp := false
		switch cand.Domain {
		case DomainCMSUpload:
			fp = cand.TargetPath != "" && strings.Contains(lb, cand.TargetPath)
		case DomainCCBot:
			fp = cand.TargetUA != "" && strings.Contains(lb, cand.TargetUA)
		default:
			if cand.TokenMarker != "" && strings.Contains(lb, cand.TokenMarker) {
				fp = true
			} else if re != nil && re.MatchString(benign) {
				fp = true
			}
		}
		if fp {
			res.BenignFPCount++
		}
	}

	res.Passed = res.CatchesTarget && (!e.cfg.RequireZeroBenignFP || res.BenignFPCount == 0)
	if res.Passed {
		res.Summary = fmt.Sprintf("命中目标绕过样本且 %d 条正常业务回归 0 误报", res.BenignTested)
	} else if !res.CatchesTarget {
		res.Summary = "未能覆盖目标样本"
	} else {
		res.Summary = fmt.Sprintf("触发 %d 条正常业务样本误报，已拒绝激活", res.BenignFPCount)
	}
	return res
}

// rebuildActiveSnapshotLocked atomically swaps the live RCU snapshot AND hot-loads
// all active DomainSemantic artifacts directly into internal/semantic!
func (e *Engine) rebuildActiveSnapshotLocked(trigger string) {
	now := e.nowFn().UTC()
	var compiled []compiledArtifact
	var activeIDs []string
	var semFamilies []semantic.PackFamily

	// Keep newest active artifacts within MaxActiveArtifacts cap
	for i := len(e.artifacts) - 1; i >= 0; i-- {
		a := e.artifacts[i]
		if a.Status != "active" {
			continue
		}
		if !a.ExpiresAt.IsZero() && now.After(a.ExpiresAt) {
			a.Status = "expired"
			continue
		}
		if len(compiled) >= e.cfg.MaxActiveArtifacts {
			break
		}
		ca := compiledArtifact{
			meta:    *a,
			lowMark: strings.ToLower(a.TokenMarker),
			lowPath: strings.ToLower(a.TargetPath),
			lowUA:   strings.ToLower(a.TargetUA),
		}
		if a.PatternExpr != "" {
			if re, err := regexp.Compile(a.PatternExpr); err == nil {
				ca.re = re
			}
		}
		compiled = append(compiled, ca)
		activeIDs = append(activeIDs, a.ID)

		if a.Domain == DomainSemantic && a.TokenMarker != "" {
			fam := semantic.PackFamily{
				ID:       a.ID,
				ModuleID: a.AttackType,
				Severity: "HIGH",
				Score:    8,
				Message:  "自迭代语义引擎命中: " + a.Title,
				Markers:  []string{strings.ToLower(a.TokenMarker)},
			}
			if a.PatternExpr != "" {
				fam.Patterns = []string{a.PatternExpr}
			}
			semFamilies = append(semFamilies, fam)
		}
	}

	e.snap.Store(&activeSnapshot{generation: e.generation, items: compiled})

	// Hot-inject active self-learned semantic families into internal/semantic!
	if len(semFamilies) > 0 {
		_ = semantic.SetPacks([]semantic.Pack{{
			Name:        "autoevolve-live",
			Version:     fmt.Sprintf("gen-%d", e.generation),
			Description: "由 FBI-WAF 全防御自迭代内核自动学习并经零误报沙箱验证的实时语义特征包",
			Families:    semFamilies,
		}})
	} else {
		// Only clear if the active pack is our autoevolve-live pack
		active := semantic.ActivePacks()
		if len(active) == 1 && active[0].Name == "autoevolve-live" {
			semantic.ClearPacks()
		}
	}

	e.history = append(e.history, GenerationRecord{
		Generation:  e.generation,
		Trigger:     trigger,
		ActiveCount: len(compiled),
		ArtifactIDs: activeIDs,
		CreatedAt:   now,
	})
	if len(e.history) > maxHistory {
		e.history = e.history[len(e.history)-maxHistory:]
	}
}

func extractCandidateToken(inc Incident) string {
	candidates := []string{inc.Payload, inc.Query}
	for _, raw := range candidates {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		// Pick the most distinctive token (length 5..64, non-trivial)
		fields := strings.FieldsFunc(s, func(r rune) bool {
			return r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == '&'
		})
		best := ""
		for _, f := range fields {
			if idx := strings.IndexByte(f, '='); idx > 0 && idx+1 < len(f) {
				f = f[idx+1:]
			}
			f = strings.Trim(f, `"' `)
			if len(f) >= 5 && len(f) <= 64 && len(f) > len(best) {
				best = f
			}
		}
		if best != "" {
			return best
		}
		if len(s) >= 5 {
			return clipStr(s, 48)
		}
	}
	return ""
}

func isSuspiciousPath(p string) bool {
	lp := strings.ToLower(strings.TrimSpace(p))
	if len(lp) < 4 || lp == "/" || lp == "/index.html" || lp == "/api/health" {
		return false
	}
	for _, marker := range []string{"admin", "debug", "backup", "config", "servlet", "upload", "shell", "console", "internal", "actuator", ".bak", ".old", ".git"} {
		if strings.Contains(lp, marker) {
			return true
		}
	}
	return false
}

func isSuspiciousBotUA(ua string) bool {
	lu := strings.ToLower(strings.TrimSpace(ua))
	if len(lu) < 5 {
		return false
	}
	for _, benign := range []string{
		"mozilla/5.0", "chrome/", "safari/", "firefox/", "edge/",
		"go-http-client", "okhttp/", "axios/", "java/", "apache-httpclient",
		"dart/", "cfnetwork", "postman", "insomnia", "prometheus", "kube-probe",
	} {
		if strings.Contains(lu, benign) {
			return false
		}
	}
	return true
}

func extractUAToken(ua string) string {
	parts := strings.Fields(strings.TrimSpace(ua))
	if len(parts) == 0 {
		return ""
	}
	tok := parts[0]
	if idx := strings.IndexByte(tok, '/'); idx > 4 {
		tok = tok[:idx]
	}
	return clipStr(tok, 32)
}

func artifactFingerprint(a Artifact) string {
	h := sha256.Sum256([]byte(string(a.Domain) + "|" + a.SiteID + "|" + a.TokenMarker + "|" + a.TargetPath + "|" + a.TargetUA))
	return hex.EncodeToString(h[:8])
}

func clipStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func shortHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// defaultBenignCorpus provides realistic normal business traffic samples for
// zero-FP regression gating before any self-learned rule can activate.
func defaultBenignCorpus() []string {
	return []string{
		"GET /index.html HTTP/1.1 Mozilla/5.0 Chrome/131.0",
		"GET /api/v1/products?category=electronics&page=2&sort=price_asc",
		"POST /api/v1/orders {\"item_id\":1024,\"qty\":2,\"note\":\"正常下单请尽快发货\"}",
		"GET /articles/2026/how-to-select-best-cloud-plan",
		"POST /api/v1/profile {\"name\":\"张三\",\"bio\":\"喜欢编程与安全架构设计\"}",
		"GET /static/app.js Mozilla/5.0 Safari/537.36",
		"GET /search?q=union+station+schedule+update",
		"POST /api/v1/comments {\"text\":\"a < 10 and b > 5 looks good\"}",
		"GET /healthz",
		"GET /api/v1/health HTTP/1.1 Go-http-client/1.1",
		"POST /api/v1/login {\"username\":\"alice@example.com\"}",
	}
}

// Ensure unused imports never occur while keeping http available for future header helpers.
var _ = http.MethodGet
var _ = sort.Strings
