package rules

import (
	"bytes"
	"net/http/httptest"
	"reflect"
	"testing"

	"fbiwaf/internal/tx"
)

func TestUploadFilenameReachesRuleUnmodified(t *testing.T) {
	body := []byte("--upload-rules\r\nContent-Disposition: form-data; name=upload; filename=safe.png\r\n\r\none\r\n--upload-rules\r\nContent-Disposition: form-data; name=upload; filename=\"../report.txt\"\r\n\r\ntwo\r\n--upload-rules--\r\n")
	request := httptest.NewRequest("POST", "http://upload.test/", bytes.NewReader(body))
	request.Header.Set("Content-Type", "multipart/form-data; boundary=upload-rules")
	transaction := tx.New()
	if err := transaction.Populate(request, "upload", "", nil, len(body)); err != nil {
		t.Fatal(err)
	}
	defer request.Body.Close()
	engine := New(Options{})
	engine.Load(map[string]string{"upload.conf": `SecRule FILES_NAMES:upload "@streq ../report.txt" "id:upload-original-name,phase:2,deny,status:403,t:none"`})
	if errs := engine.Stats().Errors; len(errs) != 0 {
		t.Fatal(errs)
	}
	// Preserve this project's existing FILES/FILES_NAMES convention and named
	// selection while making the filename value independent of the host OS.
	for _, param := range []string{"", "upload", "UPLOAD"} {
		if got := engine.getVar(transaction, VarSpec{Name: "FILES_NAMES", Param: param}); !reflect.DeepEqual(got, []string{"safe.png", "../report.txt"}) {
			t.Errorf("FILES_NAMES:%s=%q", param, got)
		}
	}
	if got := engine.getVar(transaction, VarSpec{Name: "FILES"}); !reflect.DeepEqual(got, []string{"upload"}) {
		t.Errorf("FILES convention changed: %q", got)
	}
	engine.Evaluate(transaction, 2)
	findings := transaction.Findings()
	if transaction.Action != "deny" || transaction.Status != 403 || len(findings) != 1 {
		t.Fatalf("original filename missed rule: action=%s status=%d findings=%+v", transaction.Action, transaction.Status, findings)
	}
	if findings[0].RuleID != "upload-original-name" || findings[0].Variable != "FILES_NAMES:upload" || findings[0].Evidence != "../report.txt" {
		t.Fatalf("filename evidence changed: %+v", findings)
	}
}
