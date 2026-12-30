package admin

import (
	"net/http"
	"reflect"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestLegacyDefaultActionSaveAndRejectHTTP(t *testing.T) {
	f := newReloadAtomicFixture(t)
	const content = `SecDefaultAction "phase:1,deny,status:451,t:lowercase"
SecRule REQUEST_URI "@streq /default-hit" "id:9900063,phase:1,noscore"`
	f.request(t, http.MethodPut, "/api/rules/file", f.target, content, "basic", http.StatusOK)
	f.assertTargetBytes(t, content)
	check := func() {
		t.Helper()
		tr := tx.New()
		tr.RequestURI = "/DEFAULT-HIT"
		tr.Path = tr.RequestURI
		f.rt.Engine().Evaluate(tr, 1)
		if tr.Action != "deny" || tr.Status != 451 || tr.RuleID != "9900063" {
			t.Fatalf("default action not active: action=%s status=%d id=%s", tr.Action, tr.Status, tr.RuleID)
		}
	}
	check()
	stats, items := f.rt.Engine().Stats(), f.rt.Engine().Items("", "", 0)
	for _, bad := range []string{
		`SecDefaultAction "phase:1,deny,status:200"`,
		`SecDefaultAction "phase:1,deny,t:none"`,
		`SecDefaultAction "phase:1,deny"` + "\n" + `SecDefaultAction "phase:1,pass"`,
	} {
		f.request(t, http.MethodPut, "/api/rules/file", f.target, bad+"\n"+reloadAtomicRule("9900063", "/replacement"), "basic", http.StatusBadRequest)
		f.assertTargetBytes(t, content)
		if !reflect.DeepEqual(stats, f.rt.Engine().Stats()) || !reflect.DeepEqual(items, f.rt.Engine().Items("", "", 0)) {
			t.Fatal("rejected default declaration changed the active rule set")
		}
		check()
	}
	f.request(t, http.MethodPut, "/api/rules/file", f.target, content, "", http.StatusUnauthorized)
	f.assertTargetBytes(t, content)
	check()
}

func TestV1DefaultActionFileDirectiveRemainsRestricted(t *testing.T) {
	f := newTransformNamesHTTPFixture(t)
	valid := `SecRule REQUEST_URI "@contains /default-blocked" "id:` + transformNamesRuleID + `,phase:1,deny,status:403"`
	f.request(t, http.MethodPost, "/api/v1/rules", transformNamesRuleID, valid, f.token, http.StatusOK)
	before := f.snapshot(t)
	content := "SecDefaultAction \"phase:1,deny,status:451\"\n" + valid
	response := f.request(t, http.MethodPut, "/api/v1/rules/"+transformNamesRuleID, transformNamesRuleID, content, f.token, http.StatusBadRequest)
	if !strings.Contains(response, "unsupported directive or multiline rule") {
		t.Fatalf("missing v1 resource restriction: %s", response)
	}
	f.assertUnchanged(t, before)
	assertDirectiveDecision(t, f, "/default-blocked", http.StatusForbidden)
}
