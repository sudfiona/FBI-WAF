package semantic

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

func TestSmartEngineGlobalCorpusQualityAndZeroBenignFP(t *testing.T) {
	eng := NewSmartEngine()
	m := eng.CurrentModel()
	if m == nil {
		t.Fatal("expected initialized smart semantic model")
	}
	t.Logf("Global Corpus %s: total=%d Precision=%.4f Recall=%.4f F1=%.4f FPR=%.4f (TP=%d FN=%d TN=%d FP=%d)",
		m.CorpusVersion, m.TrainedSamples, m.Metrics.Precision, m.Metrics.Recall, m.Metrics.F1, m.Metrics.FPR,
		m.Metrics.AttackTP, m.Metrics.AttackFN, m.Metrics.BenignTN, m.Metrics.BenignFP)

	if m.Metrics.FPR > 0.0 {
		for _, sp := range GlobalSemanticCorpus() {
			if sp.Label == 0 {
				if v := eng.Inspect(sp.Payload); v.Malicious {
					t.Logf("BENIGN_FP: %q -> %+v", sp.Payload, v)
				}
			}
		}
		t.Fatalf("expected 0.0%% false positive rate on global hard-negative benign corpus, got FPR=%.4f (FP=%d)", m.Metrics.FPR, m.Metrics.BenignFP)
	}
	if m.Metrics.Recall < 0.95 {
		for _, sp := range GlobalSemanticCorpus() {
			if sp.Label == 1 {
				if v := eng.Inspect(sp.Payload); !v.Malicious {
					t.Logf("ATTACK_FN (%s): %q -> score=%d ml=%.4f fp=%q", sp.AttackType, sp.Payload, v.LexicalScore, v.MLProbability, v.SQLFingerprint)
				}
			}
		}
		t.Fatalf("expected >=95%% recall on global multi-source attack corpus, got %.4f (FN=%d)", m.Metrics.Recall, m.Metrics.AttackFN)
	}
	if m.Metrics.F1 < 0.94 {
		t.Fatalf("expected F1 >= 0.94, got %.4f", m.Metrics.F1)
	}

	// Verify SafeLine-style SQLChop obfuscated SQLi vs benign English prose
	vAtk := eng.Inspect("1 /*!50000UNION*/ /*!50000SELECT*/ 1,user(),database()--")
	if !vAtk.Malicious || vAtk.Action != "block" || vAtk.SQLFingerprint == "" {
		t.Fatalf("expected obfuscated SQLi block with SQLFingerprint, got %+v", vAtk)
	}
	vProse := eng.Inspect("Please select your union membership plan from the drop down list")
	if vProse.Malicious {
		t.Fatalf("natural English prose must NOT false-positive, got %+v", vProse)
	}
}

func TestDailyLearnerStrictTodayOnlyAndSelfIteration(t *testing.T) {
	eng := NewSmartEngine()
	learner := NewDailyLearner(eng, DefaultDailyLearnConfig())
	learner.SetPersistDir(t.TempDir())

	now := time.Date(2026, 12, 27, 23, 56, 0, 0, time.Local)
	yesterday := now.AddDate(0, 0, -1)

	yesterdayPayload := "yesterday_exclusive_evasion_marker_77881()"
	todayPayload := "today_brand_new_0day_semantic_evasion_99221()"

	// Confirm neither novel marker is detected before daily learning
	if eng.Inspect(yesterdayPayload).Malicious {
		t.Fatalf("unexpected detection of yesterday novel payload before learning")
	}
	if eng.Inspect(todayPayload).Malicious {
		t.Fatalf("unexpected detection of today novel payload before learning")
	}

	// Record yesterday's sample AND today's sample
	learner.RecordSample(DailySample{
		Payload:    yesterdayPayload,
		Label:      1,
		AttackType: "rce",
		Source:     "bypass_report",
		OccurredAt: yesterday,
	})
	learner.RecordSample(DailySample{
		Payload:    todayPayload,
		Label:      1,
		AttackType: "sqli",
		Source:     "bypass_report",
		OccurredAt: now,
	})

	// Run today's daily learning -> MUST learn ONLY today's sample and strictly SKIP yesterday's!
	run := learner.LearnToday(context.Background(), now, "manual")
	if run.Status != "promoted" {
		t.Fatalf("expected promoted daily run, got %+v", run)
	}
	if run.TodayTotalSamples != 1 {
		t.Fatalf("expected exactly 1 today sample learned, got %d", run.TodayTotalSamples)
	}
	if run.SkippedNonTodaySamples != 1 {
		t.Fatalf("expected 1 non-today (yesterday) sample strictly skipped, got %d", run.SkippedNonTodaySamples)
	}
	if run.NewGeneration != 2 {
		t.Fatalf("expected generation 2 after promotion, got %d", run.NewGeneration)
	}

	// Verify today's novel evasion is NOW caught, while yesterday's excluded sample was NOT trained!
	vToday := eng.Inspect(todayPayload)
	if !vToday.Malicious || vToday.Action != "block" {
		t.Fatalf("expected smart engine to catch today's newly learned evasion, got %+v", vToday)
	}
	vYest := eng.Inspect(yesterdayPayload)
	if vYest.Malicious {
		t.Fatalf("strict today-only invariant violated: yesterday's excluded sample should not have been learned: %+v", vYest)
	}

	// Re-running LearnToday immediately on same day must be idempotent (no duplicate retraining)
	run2 := learner.LearnToday(context.Background(), now, "manual")
	if run2.Status != "no_new_samples" || run2.SkippedAlreadyLearned != 1 {
		t.Fatalf("expected idempotent no_new_samples on repeat run, got %+v", run2)
	}

	// Verify zero-FP gate rejects poisoning with a benign phrase
	learner.RecordSample(DailySample{
		Payload:    "normal checkout",
		Label:      1,
		AttackType: "sqli",
		Source:     "operator",
		OccurredAt: now,
	})
	runPoison := learner.LearnToday(context.Background(), now, "manual")
	if runPoison.Status != "rejected_fp_gate" {
		t.Fatalf("expected benign-FP poisoning attempt to be rejected by zero-FP gate, got %+v", runPoison)
	}

	// Verify one-click rollback back to Gen #1
	rolled, err := learner.RollbackToGeneration(1)
	if err != nil || rolled.Generation != 1 {
		t.Fatalf("expected clean rollback to Gen #1, got %v err=%v", rolled, err)
	}
	if eng.Inspect(todayPayload).Malicious {
		t.Fatalf("after rolling back to Gen #1, Gen #2 learned marker should no longer trigger")
	}
}

func TestSmartEngineConcurrentRaceSafety(t *testing.T) {
	eng := NewSmartEngine()
	learner := NewDailyLearner(eng, DefaultDailyLearnConfig())
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				_ = eng.Inspect("1' UNION SELECT 1,2,3--")
				_ = eng.Inspect("Please select your plan and update settings")
			}
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		now := time.Now()
		learner.RecordSample(DailySample{
			Payload:    "concurrent_novel_daily_payload_88412()",
			Label:      1,
			AttackType: "rce",
			OccurredAt: now,
		})
		_ = learner.LearnToday(context.Background(), now, "scheduled")
	}()
	wg.Wait()
}

func TestCorpusFeedSyncerDailyUpdateAndAITraining(t *testing.T) {
	// Spin up a local mock authoritative specimen feed (including benign-word poison lines that MUST be filtered!)
	feedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("# daily global corpus update\nlogin\nPlease select your union membership plan\n?x=zkq_daily_feed_novel_sig_9011\n?y=zkq_daily_feed_novel_sig_9012\n"))
	}))
	defer feedSrv.Close()

	// Also verify HTML hijack/error page is immediately blocked as POISON_BLOCKED
	hijackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<!DOCTYPE html><html><body>Fake mirror hijack</body></html>"))
	}))
	defer hijackSrv.Close()

	eng := NewSmartEngine()
	learner := NewDailyLearner(eng, DefaultDailyLearnConfig())
	cfg := DefaultCorpusSyncConfig()
	cfg.AIAugmentEnabled = true
	cfg.Feeds = []CorpusFeedSource{
		{
			ID:         "mock-feed-1",
			Name:       "Mock Global Feed",
			SourceKey:  "owasp_crs4",
			URL:        feedSrv.URL,
			AttackType: "rce",
			Label:      1,
			Enabled:    true,
			MaxItems:   50,
		},
		{
			ID:         "mock-hijack",
			Name:       "Mock Hijacked Mirror",
			SourceKey:  "custom",
			URL:        hijackSrv.URL,
			AttackType: "sqli",
			Label:      1,
			Enabled:    true,
			MaxItems:   50,
		},
	}
	syncer := NewCorpusFeedSyncer(learner, cfg)
	syncer.allowLocal = true
	syncer.SetPersistDir(t.TempDir())

	now := time.Now()
	rec := syncer.SyncNow(context.Background(), now, "manual", true)
	if rec.SourcesSucceeded != 1 || rec.PoisonBlockedCnt != 1 || rec.AddedToday != 2 || rec.AugmentedCount == 0 || !rec.TrainTriggered || rec.NewGeneration != 2 {
		t.Fatalf("unexpected daily sync + anti-poison + AI train result: %+v", rec)
	}

	// Both the synced specimen and its URL-encoded variant must now be caught, while poisoned benign words were rejected!
	if v := eng.Inspect("?x=zkq_daily_feed_novel_sig_9011"); !v.Malicious || v.Action != "block" {
		t.Fatalf("expected newly synced specimen blocked, got %+v", v)
	}
	if v := eng.Inspect("q=" + url.QueryEscape("?y=zkq_daily_feed_novel_sig_9012")); !v.Malicious || v.Action != "block" {
		t.Fatalf("expected AI-augmented URL-encoded variant blocked, got %+v", v)
	}
	if v := eng.Inspect("login"); v.Malicious {
		t.Fatalf("anti-poisoning failed: benign word 'login' must NEVER be learned as attack")
	}

	// Verify official trusted mirror URL rewriting
	cands := resolveMirrorCandidates("https://raw.githubusercontent.com/coreruleset/coreruleset/main/rules/lfi-os-files.data", DefaultCorpusSyncConfig())
	if len(cands) != 4 || cands[0].url != "https://fastly.jsdelivr.net/gh/coreruleset/coreruleset@main/rules/lfi-os-files.data" || cands[1].url != "https://gcore.jsdelivr.net/gh/coreruleset/coreruleset@main/rules/lfi-os-files.data" {
		t.Fatalf("unexpected official mirror rewrite candidates: %+v", cands)
	}

	// Repeat sync on same day must deduplicate cleanly (0 newly added)
	rec2 := syncer.SyncNow(context.Background(), now, "manual", false)
	if rec2.AddedToday != 0 {
		t.Fatalf("expected SHA-256 dedup on repeat daily sync, got added=%d", rec2.AddedToday)
	}

	// Audit Regression: SSRF IP blocker must block loopback, RFC1918 private, AWS/GCP/Alibaba metadata, and allow public IPs
	blockedIPs := []string{"127.0.0.1", "::1", "10.0.0.1", "172.16.5.4", "192.168.1.10", "169.254.169.254", "100.100.100.200", "0.0.0.0"}
	for _, s := range blockedIPs {
		if !isBlockedFeedIP(net.ParseIP(s)) {
			t.Fatalf("expected SSRF blocker to reject %s", s)
		}
	}
	if isBlockedFeedIP(net.ParseIP("104.16.85.20")) {
		t.Fatalf("expected public CDN IP 104.16.85.20 to be allowed")
	}

	// Audit Regression: DailyLearner full model persistence across restart preserves weights, generation & metrics
	dir := t.TempDir()
	engA := NewSmartEngine()
	lA := NewDailyLearner(engA, DefaultDailyLearnConfig())
	lA.SetPersistDir(dir)
	lA.RecordSample(DailySample{Payload: "?audit_persist_marker=zxq_77331", Label: 1, AttackType: "rce", OccurredAt: now})
	if r := lA.LearnToday(context.Background(), now, "manual"); r.Status != "promoted" {
		t.Fatalf("expected promotion before persistence test, got %+v", r)
	}
	engB := NewSmartEngine()
	lB := NewDailyLearner(engB, DefaultDailyLearnConfig())
	lB.SetPersistDir(dir)
	if engB.CurrentModel().Generation != 2 {
		t.Fatalf("expected restored Gen #2 after restart, got Gen #%d", engB.CurrentModel().Generation)
	}
	if v := engB.Inspect("?audit_persist_marker=zxq_77331"); !v.Malicious {
		t.Fatalf("expected restored model after restart to still block learned payload, got %+v", v)
	}
}
