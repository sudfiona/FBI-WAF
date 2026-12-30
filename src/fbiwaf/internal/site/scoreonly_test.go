package site

import (
	"testing"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/tx"
)

// TestScoreOnlyFallbackOnOutboundSemantic locks the outbound path: a deny that
// the site layer writes without a rule id (the outbound semantic case, which
// the engine does not mark) must come out as score-only instead of rule_id="".
func TestScoreOnlyFallbackOnOutboundSemantic(t *testing.T) {
	for _, action := range []string{"deny", "drop", "blocked"} {
		tr := tx.New()
		tr.Score = 7
		tr.Action = action
		tr.RuleID = ""
		tr.ScoreOnly = false

		markScoreOnlyFallback(tr, action)

		if tr.RuleID != audit.ScoreOnlyRuleID {
			t.Fatalf("%s: RuleID = %q, want %q", action, tr.RuleID, audit.ScoreOnlyRuleID)
		}
		if !tr.ScoreOnly {
			t.Fatalf("%s: ScoreOnly = false, want true", action)
		}
	}
}

// TestScoreOnlyFallbackKeepsRealRuleID guards the other direction: when a rule
// did answer for the block, the fallback must not overwrite its number.
func TestScoreOnlyFallbackKeepsRealRuleID(t *testing.T) {
	tr := tx.New()
	tr.Action = "deny"
	tr.RuleID = "101012"

	markScoreOnlyFallback(tr, "deny")

	if tr.RuleID != "101012" {
		t.Fatalf("RuleID = %q, want 101012", tr.RuleID)
	}
	if tr.ScoreOnly {
		t.Fatal("ScoreOnly = true, want false for a rule-attributed block")
	}
}

// TestScoreOnlyFallbackIgnoresPass keeps observation rows clean: a pass row
// with no score must not be labelled score-only.
func TestScoreOnlyFallbackIgnoresPass(t *testing.T) {
	tr := tx.New()
	tr.Action = "pass"

	markScoreOnlyFallback(tr, "pass")

	if tr.RuleID != "" || tr.ScoreOnly {
		t.Fatalf("pass row got RuleID=%q ScoreOnly=%v", tr.RuleID, tr.ScoreOnly)
	}
}
