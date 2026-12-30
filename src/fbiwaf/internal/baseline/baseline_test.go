package baseline

import (
	"testing"
	"time"
)

func TestBaselineLearningWhitelistAndRASPCorrelation(t *testing.T) {
	eng := NewEngine(Config{
		Enabled:            true,
		MinLearningSamples: 5,
		LengthDriftRatio:   3.0,
		RASPReverseBan:     true,
		RASPAutoBanSec:     900,
	})

	// 1. Learning phase -> becomes active at sample 5
	for i := 0; i < 5; i++ {
		if alert := eng.Observe(Observation{SiteID: "shop", Method: "POST", Route: "/api/order", QueryLen: 20, BodyLen: 120}); alert.Detected {
			t.Fatalf("unexpected drift during learning phase: %+v", alert)
		}
	}
	profs := eng.Profiles()
	if len(profs) != 1 || profs[0].State != "active" {
		t.Fatalf("expected active profile, got %+v", profs)
	}

	// 2. Anomalous body length triggers drift alert
	alert := eng.Observe(Observation{SiteID: "shop", Method: "POST", Route: "/api/order", QueryLen: 20, BodyLen: 5000})
	if !alert.Detected {
		t.Fatal("expected drift alert for oversized body")
	}

	// 3. Self-learning whitelist recommendation -> operator approval -> exact match
	rec := eng.SuggestWhitelist("shop", "/api/order", "memo", "942100", "业务备注字段误报", 3600)
	if rec.Status != "pending" || eng.IsWhitelisted("shop", "/api/order", "memo", "942100") {
		t.Fatalf("pending recommendation must not auto-whitelist: %+v", rec)
	}
	if _, err := eng.DecideRecommendation(rec.ID, "secops", true); err != nil {
		t.Fatalf("DecideRecommendation failed: %v", err)
	}
	if !eng.IsWhitelisted("shop", "/api/order", "memo", "942100") {
		t.Fatal("approved recommendation should whitelist exact tuple")
	}
	if eng.IsWhitelisted("shop", "/api/other", "memo", "942100") {
		t.Fatal("whitelist must not leak to other routes")
	}

	// 4. RASP TraceID correlation produces trusted ClientIP + reverse ban duration
	eng.RecordTrace("trc-999", "shop", "203.0.113.55")
	corr := eng.CorrelateRASP("trc-999", "jdbc_query", true)
	if !corr.Matched || corr.ClientIP != "203.0.113.55" || corr.AutoBanSec != 900 {
		t.Fatalf("unexpected RASP correlation: %+v", corr)
	}
	_ = time.Second
}
