package semantic

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// DailyLearnConfig controls the AI daily automatic semantic self-iteration loop.
type DailyLearnConfig struct {
	Enabled             bool   `json:"enabled"`
	DailyHour           int    `json:"daily_hour"`             // 0..23 local hour (default 23)
	DailyMinute         int    `json:"daily_minute"`           // 0..59 local minute (default 55)
	StrictTodayOnly     bool   `json:"strict_today_only"`      // ALWAYS locked true: only learns YYYY-MM-DD == today
	RequireZeroBenignFP bool   `json:"require_zero_benign_fp"` // mandatory benign corpus regression gate
	MaxSamplesPerDay    int    `json:"max_samples_per_day"`    // bounded memory per date bucket
	RetentionDays       int    `json:"retention_days"`         // days to retain raw sample buckets
	AIAdvisoryEnabled   bool   `json:"ai_advisory_enabled"`    // optional confined LLM daily digest
}

// DefaultDailyLearnConfig returns production-safe daily today-only learning defaults.
func DefaultDailyLearnConfig() DailyLearnConfig {
	return DailyLearnConfig{
		Enabled:             true,
		DailyHour:           23,
		DailyMinute:         55,
		StrictTodayOnly:     true,
		RequireZeroBenignFP: true,
		MaxSamplesPerDay:    5000,
		RetentionDays:       7,
		AIAdvisoryEnabled:   true,
	}
}

// DailySample is one date-bucketed sample collected from live attacks, bypasses, or FP feedback.
type DailySample struct {
	ID         string    `json:"id"`
	DateBucket string    `json:"date_bucket"` // YYYY-MM-DD (local date)
	Payload    string    `json:"payload"`
	Label      int       `json:"label"`       // 1 = malicious/bypass, 0 = benign/false-positive
	AttackType string    `json:"attack_type"` // sqli | xss | rce | ssti | lfi | ssrf | xxe | deser | nosql | webshell | benign
	Source     string    `json:"source"`      // gateway | bypass_report | fp_feedback | rasp | operator
	SiteID     string    `json:"site_id,omitempty"`
	OccurredAt time.Time `json:"occurred_at"`
	Learned    bool      `json:"learned"`
	Hash       string    `json:"hash"`
}

// DailyRunRecord records one daily self-iteration execution and its accuracy/gate outcome.
type DailyRunRecord struct {
	RunID                  string            `json:"run_id"`
	DateBucket             string            `json:"date_bucket"`
	Trigger                string            `json:"trigger"` // scheduled | manual | api
	ExecutedAt             time.Time         `json:"executed_at"`
	TodayTotalSamples      int               `json:"today_total_samples"`
	TodayAttackSamples     int               `json:"today_attack_samples"`
	TodayBenignSamples     int               `json:"today_benign_samples"`
	SkippedNonTodaySamples int               `json:"skipped_non_today_samples"`
	SkippedAlreadyLearned  int               `json:"skipped_already_learned"`
	Status                 string            `json:"status"` // promoted | no_new_samples | rejected_fp_gate
	PrevGeneration         uint64            `json:"prev_generation"`
	NewGeneration          uint64            `json:"new_generation"`
	Metrics                SmartModelMetrics `json:"metrics"`
	Summary                string            `json:"summary"`
	AIInsight              string            `json:"ai_insight,omitempty"`
}

// DailyAdvisoryFunc is an optional confined read-only AI hook that produces
// a redacted Chinese insight summary for today's learning run.
type DailyAdvisoryFunc func(ctx context.Context, dateBucket string, attackCount, benignCount int, attackTypes []string) string

// DailyLearner manages strict today-only sample collection, daily automatic
// self-iteration, zero-FP gating, generation rollback, and disk persistence.
type DailyLearner struct {
	mu           sync.Mutex
	engine       *SmartEngine
	cfg          DailyLearnConfig
	buckets      map[string][]DailySample // YYYY-MM-DD -> samples
	seenHash     map[string]bool          // YYYY-MM-DD|hash -> dedup
	runs         []DailyRunRecord
	lastAutoDate string
	persistPath  string
	advisoryFn   DailyAdvisoryFunc
}

var (
	defaultDailyOnce sync.Once
	defaultDailyInst *DailyLearner
)

// DefaultDailyLearner returns the process-wide daily smart semantic learner.
func DefaultDailyLearner() *DailyLearner {
	defaultDailyOnce.Do(func() {
		defaultDailyInst = NewDailyLearner(DefaultSmartEngine(), DefaultDailyLearnConfig())
	})
	return defaultDailyInst
}

// NewDailyLearner creates a strict today-only daily learner bound to a SmartEngine.
func NewDailyLearner(engine *SmartEngine, cfg DailyLearnConfig) *DailyLearner {
	if engine == nil {
		engine = NewSmartEngine()
	}
	cfg = normalizeDailyCfg(cfg)
	return &DailyLearner{
		engine:   engine,
		cfg:      cfg,
		buckets:  make(map[string][]DailySample),
		seenHash: make(map[string]bool),
	}
}

func normalizeDailyCfg(c DailyLearnConfig) DailyLearnConfig {
	c.StrictTodayOnly = true // Hard invariant: daily learner ALWAYS only trains today's samples
	if c.DailyHour < 0 || c.DailyHour > 23 {
		c.DailyHour = 23
	}
	if c.DailyMinute < 0 || c.DailyMinute > 59 {
		c.DailyMinute = 55
	}
	if c.MaxSamplesPerDay <= 0 || c.MaxSamplesPerDay > 50000 {
		c.MaxSamplesPerDay = 5000
	}
	if c.RetentionDays <= 0 || c.RetentionDays > 90 {
		c.RetentionDays = 7
	}
	return c
}

// SetPersistDir enables atomic JSON checkpoint persistence across restarts.
func (d *DailyLearner) SetPersistDir(dir string) {
	if d == nil || strings.TrimSpace(dir) == "" {
		return
	}
	d.mu.Lock()
	d.persistPath = filepath.Join(dir, "semantic_smart", "daily_state.json")
	d.mu.Unlock()
	_ = d.loadFromDisk()
}

// SetAdvisoryHook registers an optional read-only AI insight generator.
func (d *DailyLearner) SetAdvisoryHook(fn DailyAdvisoryFunc) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.advisoryFn = fn
	d.mu.Unlock()
}

// Config returns the active daily learner configuration.
func (d *DailyLearner) Config() DailyLearnConfig {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cfg
}

// SetConfig updates daily learner schedule/gate settings while keeping StrictTodayOnly locked true.
func (d *DailyLearner) SetConfig(c DailyLearnConfig) DailyLearnConfig {
	c = normalizeDailyCfg(c)
	d.mu.Lock()
	d.cfg = c
	d.mu.Unlock()
	_ = d.saveToDisk()
	return c
}

// RecordSample stores a traffic/attack/bypass/FP sample into its exact local YYYY-MM-DD bucket.
func (d *DailyLearner) RecordSample(s DailySample) (DailySample, bool) {
	if d == nil {
		return s, false
	}
	payload := strings.TrimSpace(s.Payload)
	if len(payload) < 3 {
		return s, false
	}
	if len(payload) > 4096 {
		payload = payload[:4096]
	}
	if s.OccurredAt.IsZero() {
		s.OccurredAt = time.Now()
	}
	bucket := strings.TrimSpace(s.DateBucket)
	if bucket == "" {
		bucket = s.OccurredAt.Local().Format("2006-01-02")
	} else if _, err := time.Parse("2006-01-02", bucket); err != nil {
		bucket = s.OccurredAt.Local().Format("2006-01-02")
	}
	if s.Label != 0 {
		s.Label = 1
	}
	if s.AttackType == "" {
		if s.Label == 0 {
			s.AttackType = "benign"
		} else {
			s.AttackType = inferAttackFamily(strings.ToLower(payload))
		}
	}
	if s.Source == "" {
		s.Source = "gateway"
	}

	sum := sha256.Sum256([]byte(fmt.Sprintf("%d|%s|%s", s.Label, s.AttackType, payload)))
	hHex := hex.EncodeToString(sum[:8])
	dedupKey := bucket + "|" + hHex

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.seenHash[dedupKey] {
		return s, false
	}
	cur := d.buckets[bucket]
	if len(cur) >= d.cfg.MaxSamplesPerDay {
		return s, false
	}
	s.ID = fmt.Sprintf("ds_%s_%d", strings.ReplaceAll(bucket, "-", ""), len(cur)+1)
	s.DateBucket = bucket
	s.Payload = payload
	s.Hash = hHex
	s.Learned = false
	d.buckets[bucket] = append(cur, s)
	d.seenHash[dedupKey] = true
	return s, true
}

// LearnToday strictly trains ONLY on unlearned samples whose DateBucket == now.Local().Format("2006-01-02").
// Samples from yesterday or any other date are NEVER included in training.
func (d *DailyLearner) LearnToday(ctx context.Context, now time.Time, trigger string) DailyRunRecord {
	if now.IsZero() {
		now = time.Now()
	}
	if trigger == "" {
		trigger = "manual"
	}
	today := now.Local().Format("2006-01-02")

	d.mu.Lock()
	cfg := d.cfg
	advisoryFn := d.advisoryFn
	curModel := d.engine.CurrentModel()
	prevGen := curModel.Generation

	// Strictly partition: ONLY today's unlearned samples enter training; count all other days as skipped.
	skippedOtherDays := 0
	for dateKey, list := range d.buckets {
		if dateKey != today {
			skippedOtherDays += len(list)
		}
	}

	todayList := d.buckets[today]
	var toLearnIdx []int
	var trainSpecimens []CorpusSpecimen
	var todayBenign []CorpusSpecimen
	attackCnt, benignCnt, skippedLearned := 0, 0, 0
	typeSet := map[string]bool{}

	for i, s := range todayList {
		if s.Learned {
			skippedLearned++
			continue
		}
		toLearnIdx = append(toLearnIdx, i)
		srcTag := "daily_ai_learned"
		if strings.HasPrefix(s.Source, "global_feed:") || s.Source == "ai_variant_synth" {
			srcTag = "daily_feed_learned"
		}
		sp := CorpusSpecimen{
			Payload:    s.Payload,
			Label:      s.Label,
			AttackType: s.AttackType,
			Source:     srcTag,
		}
		trainSpecimens = append(trainSpecimens, sp)
		if s.Label == 1 {
			attackCnt++
			typeSet[s.AttackType] = true
		} else {
			benignCnt++
			todayBenign = append(todayBenign, sp)
		}
	}

	run := DailyRunRecord{
		RunID:                  fmt.Sprintf("run_%s_%d", strings.ReplaceAll(today, "-", ""), len(d.runs)+1),
		DateBucket:             today,
		Trigger:                trigger,
		ExecutedAt:             now,
		TodayTotalSamples:      len(toLearnIdx),
		TodayAttackSamples:     attackCnt,
		TodayBenignSamples:     benignCnt,
		SkippedNonTodaySamples: skippedOtherDays,
		SkippedAlreadyLearned:  skippedLearned,
		PrevGeneration:         prevGen,
		NewGeneration:          prevGen,
		Metrics:                curModel.Metrics,
	}

	if len(toLearnIdx) == 0 {
		run.Status = "no_new_samples"
		run.Summary = fmt.Sprintf("当日 (%s) 暂无未学习的新样本（已严格排除非当日历史样本 %d 条）", today, skippedOtherDays)
		d.runs = append(d.runs, run)
		d.purgeExpiredBucketsLocked(now)
		d.mu.Unlock()
		return run
	}

	// Build balanced incremental batch: today's samples (without double-augmenting already
	// synthesized variants) + balanced benign anchor replay so class ratio never drifts into FP.
	batch := make([]CorpusSpecimen, 0, len(trainSpecimens)+800)
	augOn := DefaultCorpusSyncer().Config().AIAugmentEnabled
	for _, ts := range trainSpecimens {
		batch = append(batch, ts)
		if augOn && ts.Label == 1 && ts.Source == "daily_ai_learned" {
			for _, v := range SynthesizeDefensiveVariants(DailySample{
				Payload:    ts.Payload,
				Label:      ts.Label,
				AttackType: ts.AttackType,
			}) {
				batch = append(batch, CorpusSpecimen{
					Payload:    v.Payload,
					Label:      1,
					AttackType: ts.AttackType,
					Source:     "daily_feed_learned",
				})
			}
		}
	}
	var allBenign []CorpusSpecimen
	for _, baseSp := range GlobalSemanticBaseCorpus() {
		if baseSp.Label == 0 {
			allBenign = append(allBenign, baseSp)
		}
	}
	// Replay full benign anchor set for large daily batches (e.g. 32-feed sync) to keep 0% FPR,
	// or strided 200 anchors for tiny single-sample manual updates.
	if len(trainSpecimens) > 120 {
		batch = append(batch, allBenign...)
	} else {
		stride := 1
		if len(allBenign) > 200 {
			stride = len(allBenign) / 200
		}
		for i := 0; i < len(allBenign); i += stride {
			batch = append(batch, allBenign[i])
		}
	}
	candidate := trainSmartModel(batch, curModel, prevGen+1)

	// Mandatory Zero-FP Benign Regression Gate: test on full Global Benign Corpus + today's benign FP samples
	var benignGateCorpus []CorpusSpecimen
	for _, sp := range GlobalSemanticCorpus() {
		if sp.Label == 0 {
			benignGateCorpus = append(benignGateCorpus, sp)
		}
	}
	benignGateCorpus = append(benignGateCorpus, todayBenign...)
	benignFP := 0
	for _, bsp := range benignGateCorpus {
		if inspectWithModel(candidate, bsp.Payload).Malicious {
			benignFP++
		}
	}

	if cfg.RequireZeroBenignFP && benignFP > 0 {
		run.Status = "rejected_fp_gate"
		run.Summary = fmt.Sprintf("当日 (%s) 候选更新触发良性语料误报门禁 (%d/%d)，已自动拒绝发布以保障零误报", today, benignFP, len(benignGateCorpus))
		d.runs = append(d.runs, run)
		d.mu.Unlock()
		return run
	}

	// Promote atomically via lock-free RCU pointer
	d.engine.mu.Lock()
	d.engine.model.Store(candidate)
	d.engine.history = append(d.engine.history, candidate)
	if len(d.engine.history) > 30 {
		d.engine.history = d.engine.history[len(d.engine.history)-30:]
	}
	d.engine.mu.Unlock()

	for _, idx := range toLearnIdx {
		d.buckets[today][idx].Learned = true
	}
	d.purgeExpiredBucketsLocked(now)

	run.Status = "promoted"
	run.NewGeneration = candidate.Generation
	run.Metrics = candidate.Metrics
	run.Summary = fmt.Sprintf("已完成当日 (%s) 样本增量学习：吸收 %d 条当日新样本（攻击 %d / 良性 %d，严格排除非当日 %d 条），零误报门禁通过，模型升级至 Gen #%d",
		today, len(toLearnIdx), attackCnt, benignCnt, skippedOtherDays, candidate.Generation)

	var types []string
	for k := range typeSet {
		types = append(types, k)
	}
	d.runs = append(d.runs, run)
	if len(d.runs) > 60 {
		d.runs = d.runs[len(d.runs)-60:]
	}
	d.mu.Unlock()

	// Optional confined read-only AI daily insight (never blocks promotion)
	if cfg.AIAdvisoryEnabled && advisoryFn != nil {
		if insight := strings.TrimSpace(advisoryFn(ctx, today, attackCnt, benignCnt, types)); insight != "" {
			d.mu.Lock()
			if len(d.runs) > 0 && d.runs[len(d.runs)-1].RunID == run.RunID {
				d.runs[len(d.runs)-1].AIInsight = insight
			}
			run.AIInsight = insight
			d.mu.Unlock()
		}
	}

	_ = d.saveToDisk()
	return run
}

// RollbackToGeneration atomically rolls back the SmartEngine to a prior model generation.
func (d *DailyLearner) RollbackToGeneration(targetGen uint64) (*SmartModel, error) {
	if d == nil || d.engine == nil {
		return nil, errors.New("smart engine unavailable")
	}
	d.engine.mu.Lock()
	defer d.engine.mu.Unlock()
	for i := len(d.engine.history) - 1; i >= 0; i-- {
		if d.engine.history[i].Generation == targetGen {
			m := d.engine.history[i]
			d.engine.model.Store(m)
			return m, nil
		}
	}
	return nil, fmt.Errorf("未找到智能语义模型代际 #%d", targetGen)
}

// StartDailyScheduler launches the lightweight background daily learning loop.
// It triggers once per local day at configured DailyHour:DailyMinute, strictly learning ONLY that day's samples.
func (d *DailyLearner) StartDailyScheduler(ctx context.Context) {
	if d == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				d.maybeTriggerScheduled(ctx, now)
			}
		}
	}()
}

func (d *DailyLearner) maybeTriggerScheduled(ctx context.Context, now time.Time) {
	loc := now.Local()
	today := loc.Format("2006-01-02")
	d.mu.Lock()
	cfg := d.cfg
	alreadyRan := d.lastAutoDate == today
	due := loc.Hour() > cfg.DailyHour || (loc.Hour() == cfg.DailyHour && loc.Minute() >= cfg.DailyMinute)
	if !cfg.Enabled || alreadyRan || !due {
		d.mu.Unlock()
		return
	}
	d.lastAutoDate = today
	d.mu.Unlock()
	d.LearnToday(ctx, now, "scheduled")
}

func (d *DailyLearner) purgeExpiredBucketsLocked(now time.Time) {
	cutoff := now.Local().AddDate(0, 0, -d.cfg.RetentionDays).Format("2006-01-02")
	for k := range d.buckets {
		if k < cutoff {
			delete(d.buckets, k)
		}
	}
}

// Overview returns full live telemetry for the SafeLine Console #/semantic & API.
func (d *DailyLearner) Overview(now time.Time) map[string]any {
	if now.IsZero() {
		now = time.Now()
	}
	today := now.Local().Format("2006-01-02")
	d.mu.Lock()
	todaySamples := append([]DailySample(nil), d.buckets[today]...)
	otherDaysTotal := 0
	bucketCounts := map[string]int{}
	for k, v := range d.buckets {
		bucketCounts[k] = len(v)
		if k != today {
			otherDaysTotal += len(v)
		}
	}
	todayUnlearned := 0
	for _, s := range todaySamples {
		if !s.Learned {
			todayUnlearned++
		}
	}
	runs := make([]DailyRunRecord, 0, len(d.runs))
	for i := len(d.runs) - 1; i >= 0; i-- {
		runs = append(runs, d.runs[i])
	}
	cfg := d.cfg
	d.mu.Unlock()

	d.engine.mu.Lock()
	gens := make([]map[string]any, 0, len(d.engine.history))
	for i := len(d.engine.history) - 1; i >= 0; i-- {
		m := d.engine.history[i]
		gens = append(gens, map[string]any{
			"generation":           m.Generation,
			"trained_samples":      m.TrainedSamples,
			"learned_fingerprints": len(m.LearnedFPSet),
			"learned_tokens":       len(m.LearnedTokens),
			"metrics":              m.Metrics,
		})
	}
	d.engine.mu.Unlock()

	recentToday := todaySamples
	if len(recentToday) > 30 {
		recentToday = recentToday[len(recentToday)-30:]
	}

	return map[string]any{
		"today_date":         today,
		"config":             cfg,
		"engine":             d.engine.Stats(),
		"corpus_sync":        DefaultCorpusSyncer().Overview(),
		"today_samples":      len(todaySamples),
		"today_unlearned":    todayUnlearned,
		"other_days_samples": otherDaysTotal,
		"bucket_counts":      bucketCounts,
		"recent_today":       recentToday,
		"daily_runs":         runs,
		"generations":        gens,
	}
}

type persistedDailyState struct {
	Config         DailyLearnConfig   `json:"config"`
	Runs           []DailyRunRecord   `json:"runs"`
	LearnedFPs     map[string]string  `json:"learned_fingerprints"`
	LearnedTokens  map[string]string  `json:"learned_tokens"`
	Generation     uint64             `json:"generation"`
	TrainedSamples int                `json:"trained_samples"`
	Bias           float64            `json:"bias"`
	SparseWeights  map[int]float64    `json:"sparse_weights,omitempty"`
	Metrics        SmartModelMetrics  `json:"metrics"`
	SavedAt        time.Time          `json:"saved_at"`
}

func (d *DailyLearner) saveToDisk() error {
	d.mu.Lock()
	path := d.persistPath
	if path == "" {
		d.mu.Unlock()
		return nil
	}
	m := d.engine.CurrentModel()
	sparse := make(map[int]float64, 512)
	for i, w := range m.Weights {
		if w > 1e-6 || w < -1e-6 {
			sparse[i] = w
		}
	}
	st := persistedDailyState{
		Config:         d.cfg,
		Runs:           append([]DailyRunRecord(nil), d.runs...),
		LearnedFPs:     m.LearnedFPSet,
		LearnedTokens:  m.LearnedTokens,
		Generation:     m.Generation,
		TrainedSamples: m.TrainedSamples,
		Bias:           m.Bias,
		SparseWeights:  sparse,
		Metrics:        m.Metrics,
		SavedAt:        time.Now(),
	}
	d.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (d *DailyLearner) loadFromDisk() error {
	d.mu.Lock()
	path := d.persistPath
	d.mu.Unlock()
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var st persistedDailyState
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	d.mu.Lock()
	d.cfg = normalizeDailyCfg(st.Config)
	d.runs = st.Runs
	d.mu.Unlock()

	if st.Generation > 1 && (len(st.LearnedFPs) > 0 || len(st.LearnedTokens) > 0 || len(st.SparseWeights) > 0) {
		cur := d.engine.CurrentModel()
		restored := *cur
		restored.Generation = st.Generation
		if st.TrainedSamples > restored.TrainedSamples {
			restored.TrainedSamples = st.TrainedSamples
		}
		if len(st.SparseWeights) > 0 {
			w := make([]float64, SmartModelDim)
			for idx, val := range st.SparseWeights {
				if idx >= 0 && idx < SmartModelDim {
					w[idx] = val
				}
			}
			restored.Weights = w
			restored.Bias = st.Bias
		}
		if st.Metrics.Precision > 0 || st.Metrics.F1 > 0 {
			restored.Metrics = st.Metrics
		}
		restored.LearnedFPSet = map[string]string{}
		for k, v := range st.LearnedFPs {
			restored.LearnedFPSet[k] = v
		}
		restored.LearnedTokens = map[string]string{}
		for k, v := range st.LearnedTokens {
			restored.LearnedTokens[k] = v
		}
		d.engine.mu.Lock()
		d.engine.model.Store(&restored)
		d.engine.history = append(d.engine.history, &restored)
		d.engine.mu.Unlock()
	}
	return nil
}
