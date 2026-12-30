package admin

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"fbiwaf/internal/semantic"
)

func TestV1SmartSemanticAndDailyTodayOnlyAPI(t *testing.T) {
	srv, rt := newV1Test(t)
	tok := rt.Config().Admin.APIToken
	defer func() {
		// Restore default smart engine back to Gen #1 so other tests see clean baseline.
		_, _ = semantic.DefaultDailyLearner().RollbackToGeneration(1)
	}()

	// 1) Overview endpoint returns global corpus & strict_today_only=true
	w := requestV1(srv, http.MethodGet, "/api/v1/semantic/smart", "", tok, nil)
	if w.Code != 200 {
		t.Fatalf("GET /api/v1/semantic/smart status=%d body=%s", w.Code, w.Body.String())
	}
	var env1 struct {
		Data struct {
			Config struct {
				StrictTodayOnly bool `json:"strict_today_only"`
			} `json:"config"`
			Engine struct {
				Generation uint64 `json:"generation"`
			} `json:"engine"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env1); err != nil {
		t.Fatal(err)
	}
	if !env1.Data.Config.StrictTodayOnly {
		t.Fatalf("expected strict_today_only=true")
	}

	// 2) Inspect obfuscated SQLi passes through console WAF and is caught by SmartEngine
	w = requestV1(srv, http.MethodPost, "/api/v1/semantic/smart/inspect", `{"payload":"1' /*!50000UNION*/ SELECT user,password FROM mysql.user--"}`, tok, nil)
	if w.Code != 200 {
		t.Fatalf("POST /inspect SQLi status=%d body=%s", w.Code, w.Body.String())
	}
	var insEnv struct {
		Data semantic.SmartVerdict `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &insEnv); err != nil {
		t.Fatal(err)
	}
	if !insEnv.Data.Malicious || insEnv.Data.Action != "block" {
		t.Fatalf("expected obfuscated SQLi blocked, got %+v", insEnv.Data)
	}

	// 3) Inspect benign prose containing SQL keywords -> allowed (0% FP)
	w = requestV1(srv, http.MethodPost, "/api/v1/semantic/smart/inspect", `{"payload":"Please select your union plan and update preferences from settings"}`, tok, nil)
	if w.Code != 200 {
		t.Fatalf("POST /inspect benign status=%d body=%s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &insEnv); err != nil {
		t.Fatal(err)
	}
	if insEnv.Data.Malicious {
		t.Fatalf("expected benign prose allowed, got %+v", insEnv.Data)
	}

	// 4) Record one YESTERDAY sample and one TODAY novel evasion sample
	yesterday := time.Now().AddDate(0, 0, -1).Local().Format("2006-01-02")
	yBody := `{"payload":"qv_api_yesterday_only_9911","label":1,"attack_type":"rce","date_bucket":"` + yesterday + `"}`
	w = requestV1(srv, http.MethodPost, "/api/v1/semantic/smart/sample", yBody, tok, nil)
	if w.Code != 200 {
		t.Fatalf("POST /sample yesterday status=%d body=%s", w.Code, w.Body.String())
	}

	todayPayload := "qv_api_today_novel_bypass_8844"
	tBody := `{"payload":"` + todayPayload + `","label":1,"attack_type":"rce"}`
	w = requestV1(srv, http.MethodPost, "/api/v1/semantic/smart/sample", tBody, tok, nil)
	if w.Code != 200 {
		t.Fatalf("POST /sample today status=%d body=%s", w.Code, w.Body.String())
	}

	// 5) Trigger Train Today -> MUST learn ONLY today's sample and report skipped_non_today_samples >= 1
	w = requestV1(srv, http.MethodPost, "/api/v1/semantic/smart/train-today", `{"trigger":"api_test"}`, tok, nil)
	if w.Code != 200 {
		t.Fatalf("POST /train-today status=%d body=%s", w.Code, w.Body.String())
	}
	var trEnv struct {
		Data struct {
			Run semantic.DailyRunRecord `json:"run"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &trEnv); err != nil {
		t.Fatal(err)
	}
	run := trEnv.Data.Run
	if run.Status != "promoted" || run.SkippedNonTodaySamples < 1 || run.NewGeneration <= run.PrevGeneration {
		t.Fatalf("unexpected train-today result: %+v", run)
	}

	// 6) Verify today's novel bypass is now blocked while yesterday's sample was NOT learned
	w = requestV1(srv, http.MethodPost, "/api/v1/semantic/smart/inspect", `{"payload":"`+todayPayload+`"}`, tok, nil)
	if err := json.Unmarshal(w.Body.Bytes(), &insEnv); err != nil {
		t.Fatal(err)
	}
	if !insEnv.Data.Malicious {
		t.Fatalf("expected today's learned bypass blocked, got %+v", insEnv.Data)
	}

	w = requestV1(srv, http.MethodPost, "/api/v1/semantic/smart/inspect", `{"payload":"qv_api_yesterday_only_9911"}`, tok, nil)
	if err := json.Unmarshal(w.Body.Bytes(), &insEnv); err != nil {
		t.Fatal(err)
	}
	if insEnv.Data.Malicious {
		t.Fatalf("STRICT TODAY-ONLY VIOLATION: yesterday sample must not be learned, got %+v", insEnv.Data)
	}

	// 7) Verify config update cannot disable StrictTodayOnly
	w = requestV1(srv, http.MethodPut, "/api/v1/semantic/smart/config", `{"enabled":true,"daily_hour":22,"daily_minute":30,"strict_today_only":false,"require_zero_benign_fp":true}`, tok, nil)
	if w.Code != 200 {
		t.Fatalf("PUT /config status=%d body=%s", w.Code, w.Body.String())
	}
	var cfgEnv struct {
		Data struct {
			Config semantic.DailyLearnConfig `json:"config"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &cfgEnv); err != nil {
		t.Fatal(err)
	}
	if !cfgEnv.Data.Config.StrictTodayOnly || cfgEnv.Data.Config.DailyHour != 22 || cfgEnv.Data.Config.DailyMinute != 30 {
		t.Fatalf("unexpected saved config: %+v", cfgEnv.Data.Config)
	}

	// 8) Verify GET/PUT /api/v1/semantic/smart/feeds daily corpus update config
	w = requestV1(srv, http.MethodGet, "/api/v1/semantic/smart/feeds", "", tok, nil)
	if w.Code != 200 {
		t.Fatalf("GET /feeds status=%d body=%s", w.Code, w.Body.String())
	}
	w = requestV1(srv, http.MethodPut, "/api/v1/semantic/smart/feeds", `{"auto_sync_enabled":true,"sync_hour":23,"sync_minute":35,"ai_augment_enabled":true,"max_new_per_day":500}`, tok, nil)
	if w.Code != 200 {
		t.Fatalf("PUT /feeds status=%d body=%s", w.Code, w.Body.String())
	}

	// 9) Verify atomic rollback to Gen #1
	w = requestV1(srv, http.MethodPost, "/api/v1/semantic/smart/rollback", `{"generation":1}`, tok, nil)
	if w.Code != 200 {
		t.Fatalf("POST /rollback status=%d body=%s", w.Code, w.Body.String())
	}
	if got := semantic.DefaultSmartEngine().CurrentModel().Generation; got != 1 {
		t.Fatalf("expected rollback to Gen #1, got Gen #%d", got)
	}
}
