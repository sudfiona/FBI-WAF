package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
)

// AITaskDef defines the 9 defensive AI maintenance capabilities (Chapter 7).
type AITaskDef struct {
	Key             string `json:"key"`
	Name            string `json:"name"`
	RiskLevel       string `json:"risk_level"` // L0..L3
	Summary         string `json:"summary"`
	Prompt          string `json:"-"`
	DefaultPrompt   string `json:"default_prompt"`
	EffectivePrompt string `json:"effective_prompt"`
	IsCustomized    bool   `json:"is_customized"`
}

func (s *Server) resolvedAITaskCatalog() []AITaskDef {
	base := aiTaskCatalog()
	aiCfg := s.currentAIConfig()
	for i := range base {
		base[i].DefaultPrompt = base[i].Prompt
		base[i].EffectivePrompt = base[i].Prompt
		if aiCfg.CustomPrompts != nil {
			if custom := strings.TrimSpace(aiCfg.CustomPrompts[base[i].Key]); custom != "" {
				base[i].EffectivePrompt = custom
				base[i].IsCustomized = true
			}
		}
	}
	return base
}

func aiTaskCatalog() []AITaskDef {
	return []AITaskDef{
		{Key: "alert_fp_analysis", Name: "1. 告警和误报分析", RiskLevel: "L1", Summary: "聚类近期安全告警、识别疑似误报根因并输出临时抑制建议", Prompt: "你是 FBI-WAF 防御安全分析助手。请基于以下脱敏后的网关告警与运行统计，输出：1) 主要攻击/误报聚类摘要；2) 疑似误报根因分类；3) 建议的带 TTL 临时抑制或规则微调方案（只给建议，不直接修改生产配置）。"},
		{Key: "rule_regression", Name: "2. 规则及回归测试", RiskLevel: "L3", Summary: "生成防御规则优化草案与正负回归测试用例（只读草案）", Prompt: "你是 FBI-WAF 规则工程师助手。请针对以下脱敏站点与规则概况，生成：1) 建议补充的防御规则草案（SecLang/自定义规则格式）；2) 至少 3 条正样本与 3 条负样本的回归验证用例说明。"},
		{Key: "threshold_tuning", Name: "3. 阈值、权重、观察模式建议", RiskLevel: "L2", Summary: "评估融合评分阈值、模块权重与观察模式切换条件", Prompt: "你是 FBI-WAF 裁决调优助手。请结合当前运行模式、拦截率与错误率，在硬边界约束（block∈[0.65,0.85], observe∈[0.30,0.55]）内给出阈值、模块权重和观察期评估建议。"},
		{Key: "bot_cc_tuning", Name: "4. BOT/CC 参数建议", RiskLevel: "L2", Summary: "分析 QPS、CC 限频与人机挑战触发率并建议阶梯阈值", Prompt: "你是 FBI-WAF 流量防护调优助手。请基于当前实时 QPS、CC 限流与挑战数据，给出分接口阶梯频率限制与等候室并发容量建议。"},
		{Key: "cms_patch", Name: "5. CMS 专项补丁建议", RiskLevel: "L3", Summary: "针对常见框架/CMS 风险生成虚拟补丁与上传目录加固建议", Prompt: "你是 FBI-WAF CMS 防护专家。请结合当前站点与已知在野漏洞（CISA KEV）概况，给出虚拟补丁防护要点、禁止脚本执行目录与上传校验建议。"},
		{Key: "docs_runbook", Name: "6. 文档、运行手册、测试用例", RiskLevel: "L1", Summary: "生成面向值班运维的故障应急 SOP、回滚手册与核对清单", Prompt: "你是 FBI-WAF 运维文档助手。请基于当前部署与配置概况，生成简洁可执行的日常巡检清单、误封应急处置 SOP 与回滚步骤。"},
		{Key: "code_dep_candidate", Name: "7. 代码补丁、依赖升级候选", RiskLevel: "L3", Summary: "梳理版本、运行时依赖风险并生成升级评估候选清单", Prompt: "你是 FBI-WAF 安全工程助手。请基于当前产品版本与 Go 运行时信息，输出依赖安全巡检要点、升级前备份与灰度回归清单。"},
		{Key: "load_drift_report", Name: "8. 压测方案、配置漂移报告", RiskLevel: "L2", Summary: "制定安全容量阶梯压测方案与配置漂移核查报告", Prompt: "你是 FBI-WAF 容量与稳定性专家。请根据当前主机 CPU、内存与站点配置，输出阶梯压测方案（保留安全余量，P95 CPU≤70%）与配置漂移核查要点。"},
		{Key: "semantic_prompt_eval", Name: "9. 语义模型评估、提示词改进", RiskLevel: "L1", Summary: "评估 15 大语义分析模块灵敏度与提示词版本优化方向", Prompt: "你是 FBI-WAF 语义引擎评估助手。请基于当前 15 大语义模块配置与模板，给出灵敏度平衡评估与结构化输出提示词改进建议。"},
	}
}

// AITaskRecord tracks one Chapter 7.1 AI maintenance task through the deterministic state machine.
type AITaskRecord struct {
	ID            string `json:"id"`
	TaskType      string `json:"task_type"`
	TaskName      string `json:"task_name"`
	RiskLevel     string `json:"risk_level"`
	ModelID       string `json:"model_id"`
	PromptVersion string `json:"prompt_version"`
	OutputSchema  string `json:"output_schema"`
	Status        string `json:"status"` // WAITING_APPROVAL | APPROVED | REJECTED | FAILED
	InputSummary  string `json:"input_summary"`
	Output        string `json:"output,omitempty"`
	Error         string `json:"error,omitempty"`
	ReviewNote    string `json:"review_note,omitempty"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
	LatencyMs     int64  `json:"latency_ms"`
}

var (
	aiTasksMu sync.RWMutex
	aiTasks   = make([]AITaskRecord, 0, 64)
	aiRedRe1  = regexp.MustCompile(`(?i)(authorization|cookie|set-cookie|api[_-]?key|password|secret|token)\s*[:=]\s*[^\s,;"]+`)
	aiRedRe2  = regexp.MustCompile(`sk-[A-Za-z0-9_-]{12,}`)
)

func redactForAI(s string) string {
	s = aiRedRe2.ReplaceAllString(s, "[REDACTED_API_KEY]")
	s = aiRedRe1.ReplaceAllString(s, "$1=[REDACTED]")
	return s
}

func (s *Server) aiSecretFile() string {
	base := "data"
	if d := strings.TrimSpace(os.Getenv("FBIWAF_DATA_DIR")); d != "" {
		base = d
	} else if s.path != "" {
		base = filepath.Dir(s.path)
	}
	return filepath.Join(base, "secrets", "ai_provider.key")
}

func (s *Server) readAIKey() string {
	b, err := os.ReadFile(s.aiSecretFile())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (s *Server) writeAIKey(plain string) (string, error) {
	p := s.aiSecretFile()
	if plain == "" {
		_ = os.Remove(p)
		return "", nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(p, []byte(plain+"\n"), 0o600); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(plain))
	return "sha256:" + hex.EncodeToString(sum[:8]), nil
}

func (s *Server) currentAIConfig() config.AIProviderConfig {
	cfg := s.rt.Config()
	out := config.DefaultAIProviderConfig()
	if cfg != nil && cfg.AIProvider != nil {
		out = *cfg.AIProvider
	}
	// Enforce Chapter 7.3/7.4 non-negotiable safety defaults.
	out.AutoApply = false
	out.RequireApproval = true
	out.RedactBeforeSend = true
	if out.PromptVersion == "" {
		out.PromptVersion = "v1.0-strict-defensive"
	}
	if out.OutputSchema == "" {
		out.OutputSchema = "fbiwaf.ai.advisory.v1"
	}
	if out.TimeoutSec <= 0 {
		out.TimeoutSec = 30
	}
	if out.MaxTokens <= 0 {
		out.MaxTokens = 1024
	}
	key := s.readAIKey()
	out.KeyConfigured = key != ""
	if key != "" && out.KeyFingerprint == "" {
		sum := sha256.Sum256([]byte(key))
		out.KeyFingerprint = "sha256:" + hex.EncodeToString(sum[:8])
	}
	if key == "" {
		out.KeyFingerprint = ""
	}
	return out
}

func (s *Server) aiHTTPClient(aiCfg config.AIProviderConfig) *http.Client {
	timeout := time.Duration(aiCfg.TimeoutSec) * time.Second
	if timeout < 5*time.Second {
		timeout = 30 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("too many redirects")
			}
			_, err := config.ValidateAIEndpoint(req.URL.String(), aiCfg.AllowPrivateEndpoint)
			return err
		},
	}
}

func sanitizeAIError(err error, apiKey string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if apiKey != "" {
		msg = strings.ReplaceAll(msg, apiKey, "[REDACTED]")
	}
	return redactForAI(msg)
}

// v1AIProvider handles GET/PUT/DELETE /api/v1/ai/provider.
func (s *Server) v1AIProvider(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET", "PUT", "DELETE") {
		return
	}
	if r.Method == "GET" {
		aiTasksMu.RLock()
		taskCount := len(aiTasks)
		aiTasksMu.RUnlock()
		v1JSON(w, 200, "ok", map[string]any{
			"provider":     s.currentAIConfig(),
			"task_catalog": s.resolvedAITaskCatalog(),
			"guardrails":   AIGuardrailLocks(),
			"task_count":   taskCount,
		})
		return
	}

	if r.Method == "DELETE" {
		// Revoke API Key & disable AI provider immediately
		_, _ = s.writeAIKey("")
		_ = s.mutate(func(c *config.Config) error {
			cur := s.currentAIConfig()
			cur.Enabled = false
			cur.KeyConfigured = false
			cur.KeyFingerprint = ""
			c.AIProvider = &cur
			return nil
		})
		if s.rt.Log() != nil {
			s.rt.Log().Write(audit.Event{Kind: "management", Action: "AI_KEY_REVOKE", Msg: "AI provider key revoked and disabled"})
		}
		v1JSON(w, 200, "AI API Key 已撤销并禁用 AI 接入", map[string]any{"provider": s.currentAIConfig()})
		return
	}

	var in struct {
		config.AIProviderConfig
		APIKey string `json:"api_key,omitempty"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if _, err := config.ValidateAIEndpoint(in.BaseURL, in.AllowPrivateEndpoint); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	cur := s.currentAIConfig()
	fp := cur.KeyFingerprint
	keyConfigured := cur.KeyConfigured
	if strings.TrimSpace(in.APIKey) != "" {
		var err error
		fp, err = s.writeAIKey(strings.TrimSpace(in.APIKey))
		if err != nil {
			v1Error(w, 500, "保存密钥失败")
			return
		}
		keyConfigured = true
	}

	next := in.AIProviderConfig
	next.BaseURL = strings.TrimRight(strings.TrimSpace(next.BaseURL), "/")
	// Preserve existing custom prompts when updating provider settings unless explicitly changed via /ai/prompts.
	if next.CustomPrompts == nil && len(cur.CustomPrompts) > 0 {
		next.CustomPrompts = cur.CustomPrompts
	}
	next.AutoApply = false
	next.RequireApproval = true
	next.RedactBeforeSend = true
	next.KeyFingerprint = fp
	next.KeyConfigured = keyConfigured
	if next.PromptVersion == "" {
		next.PromptVersion = "v1.0-strict-defensive"
	}
	if next.OutputSchema == "" {
		next.OutputSchema = "fbiwaf.ai.advisory.v1"
	}
	if next.TimeoutSec < 5 || next.TimeoutSec > 180 {
		next.TimeoutSec = 30
	}
	if next.MaxTokens < 64 || next.MaxTokens > 16384 {
		next.MaxTokens = 1024
	}
	if next.MaxConcurrency < 1 || next.MaxConcurrency > 10 {
		next.MaxConcurrency = 2
	}
	if next.DailyTaskLimit < 1 || next.DailyTaskLimit > 5000 {
		next.DailyTaskLimit = 100
	}
	if next.DailyBudgetUSD < 0 {
		next.DailyBudgetUSD = 0
	}

	if err := s.mutate(func(c *config.Config) error {
		cp := next
		c.AIProvider = &cp
		return nil
	}); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{
			Kind:   "management",
			Action: "AI_PROVIDER_UPDATE",
			Msg:    fmt.Sprintf("enabled=%v base_url=%s model=%s key_fp=%s", next.Enabled, next.BaseURL, next.DefaultModel, next.KeyFingerprint),
		})
	}
	v1JSON(w, 200, "AI 推理模型配置已保存（密钥已隔离存储）", map[string]any{"provider": s.currentAIConfig()})
}

// v1AIModels handles GET /api/v1/ai/models (live fetch of models authorized for the current key).
func (s *Server) v1AIModels(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET") {
		return
	}
	aiCfg := s.currentAIConfig()
	apiKey := s.readAIKey()
	if apiKey == "" {
		v1Error(w, 400, "请先配置并保存 AI API Key")
		return
	}
	if _, err := config.ValidateAIEndpoint(aiCfg.BaseURL, aiCfg.AllowPrivateEndpoint); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	endpoint := strings.TrimRight(aiCfg.BaseURL, "/") + "/models"
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(aiCfg.TimeoutSec)*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		v1Error(w, 400, sanitizeAIError(err, apiKey))
		return
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	if aiCfg.Organization != "" {
		req.Header.Set("OpenAI-Organization", aiCfg.Organization)
	}
	if aiCfg.Project != "" {
		req.Header.Set("OpenAI-Project", aiCfg.Project)
	}
	resp, err := s.aiHTTPClient(aiCfg).Do(req)
	if err != nil {
		v1Error(w, 502, "拉取模型列表失败: "+sanitizeAIError(err, apiKey))
		return
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode >= 300 {
		v1Error(w, 502, fmt.Sprintf("上游模型接口返回 HTTP %d: %s", resp.StatusCode, redactForAI(strings.TrimSpace(string(raw)))))
		return
	}
	var doc struct {
		Data []struct {
			ID      string `json:"id"`
			OwnedBy string `json:"owned_by"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		v1Error(w, 502, "解析模型列表 JSON 失败")
		return
	}
	models := make([]map[string]string, 0, len(doc.Data))
	for _, m := range doc.Data {
		if m.ID != "" {
			models = append(models, map[string]string{"id": m.ID, "owned_by": m.OwnedBy})
		}
	}
	sort.Slice(models, func(i, j int) bool { return models[i]["id"] < models[j]["id"] })
	v1JSON(w, 200, "ok", map[string]any{"total": len(models), "models": models})
}

func (s *Server) callAIChat(ctx context.Context, aiCfg config.AIProviderConfig, apiKey, modelID, sysPrompt, userPrompt string, maxTokens int) (string, int64, error) {
	if modelID == "" {
		return "", 0, fmt.Errorf("未固定选择 model_id，禁止静默猜测模型")
	}
	endpoint := strings.TrimRight(aiCfg.BaseURL, "/") + "/chat/completions"
	// Hard confinement: NEVER attach tools/functions/tool_choice. Pure read-only text advisory only.
	payload := map[string]any{
		"model":       modelID,
		"max_tokens":  maxTokens,
		"temperature": 0.2,
		"messages": []map[string]string{
			{"role": "system", "content": BuildConfinedSystemPrompt(sysPrompt)},
			{"role": "user", "content": redactForAI(userPrompt)},
		},
	}
	bodyBytes, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	if aiCfg.Organization != "" {
		req.Header.Set("OpenAI-Organization", aiCfg.Organization)
	}
	if aiCfg.Project != "" {
		req.Header.Set("OpenAI-Project", aiCfg.Project)
	}
	start := time.Now()
	resp, err := s.aiHTTPClient(aiCfg).Do(req)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return "", latency, fmt.Errorf("%s", sanitizeAIError(err, apiKey))
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode >= 300 {
		return "", latency, fmt.Errorf("HTTP %d: %s", resp.StatusCode, redactForAI(strings.TrimSpace(string(raw))))
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 {
		return "", latency, fmt.Errorf("推理响应格式无效")
	}
	return strings.TrimSpace(out.Choices[0].Message.Content), latency, nil
}

// v1AIProviderTest handles POST /api/v1/ai/provider/test (minimal inference probe).
func (s *Server) v1AIProviderTest(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "POST") {
		return
	}
	aiCfg := s.currentAIConfig()
	apiKey := s.readAIKey()
	if apiKey == "" {
		v1Error(w, 400, "请先配置并保存 API Key")
		return
	}
	var in struct {
		ModelID string `json:"model_id"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in)
	modelID := strings.TrimSpace(in.ModelID)
	if modelID == "" {
		modelID = aiCfg.DefaultModel
	}
	if modelID == "" {
		v1Error(w, 400, "请先在可用模型列表中选择并固定 model_id")
		return
	}
	if _, err := config.ValidateAIEndpoint(aiCfg.BaseURL, aiCfg.AllowPrivateEndpoint); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(aiCfg.TimeoutSec)*time.Second)
	defer cancel()
	reply, ms, err := s.callAIChat(ctx, aiCfg, apiKey, modelID, "Reply with OK only.", "Connectivity verification ping.", 16)
	if err != nil {
		v1Error(w, 502, "最小推理验证失败: "+err.Error())
		return
	}
	v1JSON(w, 200, "最小推理验证通过", map[string]any{
		"ok":         true,
		"model_id":   modelID,
		"latency_ms": ms,
		"reply":      reply,
	})
}

// v1AITasks handles GET/POST /api/v1/ai/tasks and POST /api/v1/ai/tasks/{id}/approve|reject.
func (s *Server) v1AITasks(w http.ResponseWriter, r *http.Request, tail string) {
	if tail != "" {
		parts := strings.Split(strings.Trim(tail, "/"), "/")
		if len(parts) == 2 && r.Method == "POST" && (parts[1] == "approve" || parts[1] == "reject") {
			taskID, action := parts[0], parts[1]
			var in struct {
				Note string `json:"note"`
			}
			_ = json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&in)
			aiTasksMu.Lock()
			found := false
			var updated AITaskRecord
			for i := range aiTasks {
				if aiTasks[i].ID == taskID {
					if aiTasks[i].Status == "REJECTED" && action == "approve" {
						aiTasksMu.Unlock()
						v1Error(w, 409, "已拒绝的任务不可被改回批准状态")
						return
					}
					if action == "approve" {
						aiTasks[i].Status = "APPROVED"
					} else {
						aiTasks[i].Status = "REJECTED"
					}
					aiTasks[i].ReviewNote = strings.TrimSpace(in.Note)
					aiTasks[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
					updated = aiTasks[i]
					found = true
					break
				}
			}
			aiTasksMu.Unlock()
			if !found {
				v1Error(w, 404, "未找到指定 AI 任务")
				return
			}
			if s.rt.Log() != nil {
				s.rt.Log().Write(audit.Event{Kind: "management", Action: "AI_TASK_" + strings.ToUpper(action), Msg: "task=" + taskID})
			}
			v1JSON(w, 200, "ok", updated)
			return
		}
		v1Error(w, 404, "endpoint not found")
		return
	}

	if !v1Method(w, r, "GET", "POST") {
		return
	}
	if r.Method == "GET" {
		aiTasksMu.RLock()
		cp := make([]AITaskRecord, len(aiTasks))
		copy(cp, aiTasks)
		aiTasksMu.RUnlock()
		v1JSON(w, 200, "ok", map[string]any{"total": len(cp), "items": cp})
		return
	}

	aiCfg := s.currentAIConfig()
	if !aiCfg.Enabled {
		v1Error(w, 400, "AI 维护助手当前未启用，请先在上方开启并保存配置")
		return
	}
	apiKey := s.readAIKey()
	if apiKey == "" {
		v1Error(w, 400, "请先配置 API Key")
		return
	}

	var in struct {
		TaskType string `json:"task_type"`
		ModelID  string `json:"model_id"`
		Context  string `json:"context"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	var def *AITaskDef
	for _, item := range s.resolvedAITaskCatalog() {
		if item.Key == in.TaskType {
			c := item
			def = &c
			break
		}
	}
	if def == nil {
		v1Error(w, 400, "不支持的 AI 维护任务类型")
		return
	}
	// Defense-in-depth: re-verify effective prompt & user context against prompt firewall before calling model.
	if err := ValidateCustomPrompt(def.EffectivePrompt); err != nil {
		if s.rt.Log() != nil {
			s.rt.Log().Write(audit.Event{Kind: "management", Action: "AI_PROMPT_POLICY_VIOLATION", Msg: "task=" + def.Key + " " + err.Error()})
		}
		v1Error(w, 400, err.Error())
		return
	}
	if ctxTxt := strings.TrimSpace(in.Context); ctxTxt != "" {
		if err := ValidateCustomPrompt(ctxTxt); err != nil {
			if s.rt.Log() != nil {
				s.rt.Log().Write(audit.Event{Kind: "management", Action: "AI_CONTEXT_POLICY_VIOLATION", Msg: "task=" + def.Key + " " + err.Error()})
			}
			v1Error(w, 400, "补充上下文触发安全护栏: "+err.Error())
			return
		}
	}
	modelID := strings.TrimSpace(in.ModelID)
	if modelID == "" && aiCfg.TaskModels != nil {
		modelID = strings.TrimSpace(aiCfg.TaskModels[def.Key])
	}
	if modelID == "" {
		modelID = aiCfg.DefaultModel
	}
	if modelID == "" {
		v1Error(w, 400, "请先选择并固定推理模型 model_id")
		return
	}

	// Build redacted telemetry context snapshot (zero secrets/bodies).
	sysSnap := s.collectSystemMetrics()
	cfg := s.rt.Config()
	snapSummary := fmt.Sprintf("产品版本: %s | 全局模式: %s | 站点数: %d | CPU: %v%% | 内存: %v/%v MB | 补充说明: %s",
		config.Version, cfg.Mode, len(cfg.Sites), sysSnap["cpu_pct"], sysSnap["mem_used_mb"], sysSnap["mem_total_mb"], redactForAI(strings.TrimSpace(in.Context)))

	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(aiCfg.TimeoutSec)*time.Second)
	defer cancel()
	nowStr := time.Now().UTC().Format(time.RFC3339)
	rec := AITaskRecord{
		ID:            fmt.Sprintf("ait_%d", time.Now().UnixNano()),
		TaskType:      def.Key,
		TaskName:      def.Name,
		RiskLevel:     def.RiskLevel,
		ModelID:       modelID,
		PromptVersion: aiCfg.PromptVersion,
		OutputSchema:  aiCfg.OutputSchema,
		InputSummary:  snapSummary,
		CreatedAt:     nowStr,
		UpdatedAt:     nowStr,
	}
	reply, ms, err := s.callAIChat(ctx, aiCfg, apiKey, modelID, def.EffectivePrompt, snapSummary, aiCfg.MaxTokens)
	rec.LatencyMs = ms
	if err != nil {
		rec.Status = "FAILED"
		rec.Error = err.Error()
	} else {
		sanitizedReply, _ := AuditAIOutput(reply)
		rec.Status = "WAITING_APPROVAL"
		rec.Output = sanitizedReply
	}

	aiTasksMu.Lock()
	aiTasks = append([]AITaskRecord{rec}, aiTasks...)
	if len(aiTasks) > 100 {
		aiTasks = aiTasks[:100]
	}
	aiTasksMu.Unlock()
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "AI_TASK_RUN", Msg: fmt.Sprintf("id=%s type=%s model=%s status=%s", rec.ID, rec.TaskType, rec.ModelID, rec.Status)})
	}
	if err != nil {
		v1Error(w, 502, "AI 推理执行失败: "+err.Error())
		return
	}
	v1JSON(w, 200, "AI 分析任务已完成（等待人工审批，未自动变更线上配置）", rec)
}

// v1AIPrompts handles GET/PUT /api/v1/ai/prompts and POST /api/v1/ai/prompts/reset.
func (s *Server) v1AIPrompts(w http.ResponseWriter, r *http.Request, reset bool) {
	if reset {
		if !v1Method(w, r, http.MethodPost) {
			return
		}
		var in struct {
			TaskType string `json:"task_type"`
			All      bool   `json:"all"`
		}
		if r.ContentLength > 0 {
			if !v1Decode(w, r, &in) {
				return
			}
		} else {
			in.All = true
		}
		if !in.All && strings.TrimSpace(in.TaskType) == "" {
			v1Error(w, 400, "请指定 task_type 或设置 all=true")
			return
		}
		if !in.All {
			valid := false
			for _, item := range aiTaskCatalog() {
				if item.Key == in.TaskType {
					valid = true
					break
				}
			}
			if !valid {
				v1Error(w, 400, "不支持的任务类型: "+in.TaskType)
				return
			}
		}
		if err := s.mutate(func(c *config.Config) error {
			cur := s.currentAIConfig()
			if in.All || cur.CustomPrompts == nil {
				cur.CustomPrompts = nil
			} else {
				cp := make(map[string]string, len(cur.CustomPrompts))
				for k, v := range cur.CustomPrompts {
					if k != in.TaskType {
						cp[k] = v
					}
				}
				if len(cp) == 0 {
					cur.CustomPrompts = nil
				} else {
					cur.CustomPrompts = cp
				}
			}
			c.AIProvider = &cur
			return nil
		}); err != nil {
			v1Error(w, 400, err.Error())
			return
		}
		msg := "已一键恢复该任务的默认提示词"
		auditMsg := "task=" + in.TaskType
		if in.All {
			msg = "已一键恢复全部 9 项 AI 维护任务的默认提示词"
			auditMsg = "all=true"
		}
		if s.rt.Log() != nil {
			s.rt.Log().Write(audit.Event{Kind: "management", Action: "AI_PROMPT_RESET", Msg: auditMsg})
		}
		v1JSON(w, 200, msg, map[string]any{
			"task_catalog": s.resolvedAITaskCatalog(),
			"guardrails":   AIGuardrailLocks(),
		})
		return
	}

	if !v1Method(w, r, http.MethodGet, http.MethodPut) {
		return
	}
	if r.Method == http.MethodGet {
		v1JSON(w, 200, "ok", map[string]any{
			"task_catalog": s.resolvedAITaskCatalog(),
			"guardrails":   AIGuardrailLocks(),
		})
		return
	}

	var in struct {
		TaskType string            `json:"task_type"`
		Prompt   string            `json:"prompt"`
		Prompts  map[string]string `json:"prompts"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	updates := map[string]string{}
	if strings.TrimSpace(in.TaskType) != "" {
		updates[strings.TrimSpace(in.TaskType)] = in.Prompt
	}
	for k, v := range in.Prompts {
		updates[strings.TrimSpace(k)] = v
	}
	if len(updates) == 0 {
		v1Error(w, 400, "请提供待保存的 task_type 和 prompt")
		return
	}
	known := map[string]string{}
	for _, item := range aiTaskCatalog() {
		known[item.Key] = item.Prompt
	}
	for k, v := range updates {
		if _, ok := known[k]; !ok {
			v1Error(w, 400, "不支持的 AI 任务类型: "+k)
			return
		}
		if err := ValidateCustomPrompt(v); err != nil {
			if s.rt.Log() != nil {
				s.rt.Log().Write(audit.Event{Kind: "management", Action: "AI_PROMPT_POLICY_VIOLATION", Msg: "task=" + k + " " + err.Error()})
			}
			v1Error(w, 400, err.Error())
			return
		}
	}

	if err := s.mutate(func(c *config.Config) error {
		cur := s.currentAIConfig()
		cp := make(map[string]string, len(cur.CustomPrompts)+len(updates))
		for k, v := range cur.CustomPrompts {
			cp[k] = v
		}
		for k, v := range updates {
			trimmed := strings.TrimSpace(v)
			if trimmed == strings.TrimSpace(known[k]) {
				delete(cp, k) // identical to default -> treat as default
			} else {
				cp[k] = trimmed
			}
		}
		if len(cp) == 0 {
			cur.CustomPrompts = nil
		} else {
			cur.CustomPrompts = cp
		}
		c.AIProvider = &cur
		return nil
	}); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	if s.rt.Log() != nil {
		keys := make([]string, 0, len(updates))
		for k := range updates {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "AI_PROMPT_UPDATE", Msg: "tasks=" + strings.Join(keys, ",")})
	}
	v1JSON(w, 200, "自定义提示词已通过安全护栏校验并保存（内核安全宪章仍强制置顶生效）", map[string]any{
		"task_catalog": s.resolvedAITaskCatalog(),
		"guardrails":   AIGuardrailLocks(),
	})
}
