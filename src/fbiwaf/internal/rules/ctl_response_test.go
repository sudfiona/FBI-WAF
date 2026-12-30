package rules

import (
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func responseViewFixture() *tx.Response {
	return &tx.Response{Status: 418, ContentType: "text/plain", Header: http.Header{"X-Origin": {"visible"}}, Body: []byte("private-response")}
}

func TestCtlResponseVariableView(t *testing.T) {
	e := New(Options{})
	for _, off := range []bool{false, true} {
		for _, row := range []struct {
			name, param string
			on, off     []string
		}{
			{"RESPONSE_BODY", "", []string{"private-response"}, nil},
			{"RESPONSE_BODY_LENGTH", "", []string{"16"}, nil},
			{"RESPONSE_STATUS", "", []string{"418"}, []string{"418"}},
			{"RESPONSE_CONTENT_TYPE", "", []string{"text/plain"}, []string{"text/plain"}},
			{"RESPONSE_HEADERS", "X-Origin", []string{"visible"}, []string{"visible"}},
			{"RESPONSE_HEADERS_NAMES", "", []string{"X-Origin"}, []string{"X-Origin"}},
		} {
			t.Run(fmt.Sprintf("%s/off=%t", row.name, off), func(t *testing.T) {
				tr := tx.New()
				tr.Resp, tr.RespAccessOff = responseViewFixture(), off
				want := row.on
				if off {
					want = row.off
				}
				if got := e.getVar(tr, VarSpec{Name: row.name, Param: row.param}); !reflect.DeepEqual(got, want) {
					t.Fatalf("got %q want %q", got, want)
				}
				if string(tr.Resp.Body) != "private-response" || tr.Resp.Status != 418 || tr.Resp.Header.Get("X-Origin") != "visible" {
					t.Fatal("inspection view modified response")
				}
			})
		}
	}
}

func TestCtlResponseLateArrivalAndToggle(t *testing.T) {
	for _, detect := range []bool{false, true} {
		t.Run(fmt.Sprint(detect), func(t *testing.T) {
			e := chainEngine(t, `SecRule RESPONSE_BODY "@contains private" "id:early,phase:2,noscore,setvar:tx.early=yes"
SecRule RESPONSE_STATUS "@eq 418" "id:earlystatus,phase:2,noscore,setvar:tx.earlystatus=yes"
SecRule RESPONSE_HEADERS:X-Origin "@streq visible" "id:earlyheader,phase:2,noscore,setvar:tx.earlyheader=yes"
SecRule RESPONSE_BODY "@contains private" "id:before,phase:3,noscore,setvar:tx.before=yes,setvar:tx.saved=%{MATCHED_VAR}"
SecAction "id:off,phase:3,noscore,ctl:responseBodyAccess=Off,setvar:tx.hidden=%{RESPONSE_BODY}"
SecRule RESPONSE_BODY "@contains private" "id:leak,phase:3,noscore,setvar:tx.leak=yes"
SecRule &RESPONSE_BODY "@eq 0" "id:count,phase:3,noscore,setvar:tx.count=yes"
SecAction "id:on,phase:4,noscore,ctl:responseBodyAccess=On,setvar:tx.restored=%{RESPONSE_BODY}"
SecRule RESPONSE_BODY "@contains private" "id:after,phase:4,noscore,setvar:tx.after=yes"
SecRule RESPONSE_STATUS "@eq 418" "id:status,phase:4,noscore,setvar:tx.status=yes"
SecRule RESPONSE_HEADERS:X-Origin "@streq visible" "id:header,phase:4,noscore,setvar:tx.header=yes"`)
			tr := tx.New()
			for phase := 2; phase <= 4; phase++ {
				if phase == 3 {
					tr.Resp = responseViewFixture()
				}
				if detect {
					e.Detect(tr, phase, nil)
				} else {
					e.Evaluate(tr, phase)
				}
			}
			for key, want := range map[string]string{"early": "", "earlystatus": "", "earlyheader": "", "before": "yes", "saved": "private-response", "hidden": "", "leak": "", "count": "yes", "restored": "private-response", "after": "yes", "status": "yes", "header": "yes"} {
				if got := tr.GetTX(key); got != want {
					t.Errorf("%s=%q want=%q", key, got, want)
				}
			}
			if tr.RespAccessOff {
				t.Error("On did not restore")
			}
		})
	}
}

func TestCtlResponseSemanticRestore(t *testing.T) {
	for _, off := range []string{"Off", "0"} {
		for _, on := range []string{"On", "1"} {
			t.Run(off+"/"+on, func(t *testing.T) {
				e := New(Options{Semantic: true, SemanticMinScore: 1})
				e.Load(map[string]string{"ctl.conf": fmt.Sprintf("SecAction \"id:off,phase:3,noscore,ctl:responseBodyAccess=%s\"\nSecAction \"id:on,phase:4,noscore,ctl:responseBodyAccess=%s\"", off, on)})
				if errs := e.Stats().Errors; len(errs) > 0 {
					t.Fatal(errs)
				}
				tr := tx.New()
				tr.Resp = &tx.Response{Header: http.Header{}, Body: []byte("<?php eval($_POST['cmd']); ?>")}
				e.Evaluate(tr, 3)
				before := len(tr.Findings())
				e.EvaluateResponseSemantic(tr)
				if !tr.RespAccessOff || len(tr.Findings()) != before {
					t.Fatal("Off did not hide semantic input")
				}
				e.Evaluate(tr, 4)
				e.EvaluateResponseSemantic(tr)
				found := false
				for _, f := range tr.Findings() {
					found = found || strings.HasPrefix(f.RuleID, "semantic/")
				}
				if tr.RespAccessOff || !found {
					t.Fatal("On did not restore semantic input")
				}
			})
		}
	}
}
