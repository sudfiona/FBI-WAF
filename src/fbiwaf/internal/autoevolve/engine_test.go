package autoevolve

import (
	"testing"

	"fbiwaf/internal/semantic"
)

func TestAllDefenseSelfLearningBypassImmunityAndRollback(t *testing.T) {
	t.Cleanup(semantic.ClearPacks)
	semantic.ClearPacks()

	eng := NewEngine(DefaultConfig())
	novelPayload := "custom_bypass_evasion_marker_99123()"

	// 1. Before learning: neither autoevolve nor semantic catches the novel bypass
	if m := eng.MatchRequest("shop", "/api/search", "q="+novelPayload, "", "Mozilla/5.0"); m.Matched {
		t.Fatalf("unexpected match before learning: %+v", m)
	}
	if hits := semantic.AnalyzeText(novelPayload, nil); len(hits) != 0 {
		t.Fatalf("expected 0 semantic hits before learning, got %+v", hits)
	}

	// 2. Feed a bypass incident (including suspicious path + bot UA)
	inc, created := eng.IngestIncident(Incident{
		Kind:       "bypass_detected",
		Source:     "rasp",
		SiteID:     "shop",
		Method:     "POST",
		Path:       "/internal/debug/legacy_admin",
		Query:      "q=" + novelPayload,
		UserAgent:  "NovelBypassScanner/2.0",
		Payload:    novelPayload,
		AttackType: "rce",
		BypassNote: "RASP caught novel evasion",
	})
	if !inc.Learned || len(created) < 4 {
		t.Fatalf("expected multi-domain self-learned artifacts, got learned=%v count=%d", inc.Learned, len(created))
	}

	// Verify multi-domain synthesis (Semantic + CRS + CMS + CC/Bot + Fusion)
	domains := map[Domain]bool{}
	for _, a := range created {
		domains[a.Domain] = true
		if a.Status != "active" || !a.Sandbox.Passed || a.Sandbox.BenignFPCount != 0 {
			t.Fatalf("expected active zero-FP artifact, got %+v", a)
		}
	}
	for _, want := range []Domain{DomainSemantic, DomainRulesCRS, DomainCMSUpload, DomainCCBot, DomainBaselineFusion} {
		if !domains[want] {
			t.Fatalf("missing self-learned artifact for domain %s (got %+v)", want, domains)
		}
	}

	// 3. Immediate live vaccination: BOTH autoevolve data-plane AND semantic engine now catch it!
	if m := eng.MatchRequest("shop", "/api/search", "q="+novelPayload, "", "Mozilla/5.0"); !m.Matched {
		t.Fatal("expected autoevolve MatchRequest to block novel bypass immediately")
	}
	if hits := semantic.AnalyzeText(novelPayload, nil); len(hits) == 0 {
		t.Fatal("expected hot-injected semantic engine to catch novel bypass immediately")
	}
	// Normal traffic stays 0 false positives
	if m := eng.MatchRequest("shop", "/api/v1/products", "page=2", "正常下单", "Mozilla/5.0"); m.Matched {
		t.Fatalf("false positive on benign traffic: %+v", m)
	}

	// 4. Response leak learning (DomainResponseDLP)
	_, dlpCreated := eng.IngestIncident(Incident{
		Kind:       "response_leak",
		Source:     "gateway",
		SiteID:     "shop",
		Payload:    "INTERNAL_SECRET_DUMP_TOKEN_7788",
		AttackType: "data_leak",
	})
	if len(dlpCreated) == 0 {
		t.Fatal("expected response DLP artifact to be learned")
	}
	if rm := eng.MatchResponse("shop", []byte("body contains INTERNAL_SECRET_DUMP_TOKEN_7788 here")); !rm.Matched {
		t.Fatal("expected MatchResponse to catch learned response leak")
	}

	// 5. Generation rollback cleanly restores generation 0 (no active learned blocks)
	if _, err := eng.RollbackToGeneration(0); err != nil {
		t.Fatalf("RollbackToGeneration failed: %v", err)
	}
	if m := eng.MatchRequest("shop", "/api/search", "q="+novelPayload, "", "Mozilla/5.0"); m.Matched {
		t.Fatalf("expected clean state after rollback to gen 0, got %+v", m)
	}
	if hits := semantic.AnalyzeText(novelPayload, nil); len(hits) != 0 {
		t.Fatalf("expected semantic pack cleared after rollback to gen 0, got %+v", hits)
	}
}

func TestBenignFalsePositiveRejectionGate(t *testing.T) {
	eng := NewEngine(DefaultConfig())
	// Feed a token that occurs inside normal benign traffic ("electronics") -> MUST be rejected by sandbox gate!
	_, created := eng.IngestIncident(Incident{
		Kind:       "bypass_detected",
		Source:     "operator",
		SiteID:     "shop",
		Payload:    "electronics",
		AttackType: "sqli",
	})
	for _, a := range created {
		if a.Domain == DomainSemantic || a.Domain == DomainRulesCRS {
			if a.Status == "active" || a.Sandbox.Passed {
				t.Fatalf("benign token must be rejected by zero-FP gate, got %+v", a)
			}
		}
	}
}
