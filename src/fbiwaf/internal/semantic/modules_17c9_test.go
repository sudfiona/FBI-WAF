package semantic

import (
	"net/http"
	"testing"
)

func TestEvaluateAll15SemanticModulesAndModes(t *testing.T) {
	hdr := http.Header{}
	hdr.Set("Origin", "https://evil.example")
	args := []Arg{
		{Name: "q", Value: "1' UNION SELECT username,password FROM users--", Where: "query"},
		{Name: "x", Value: "<svg onload=alert(1)>", Where: "query"},
		{Name: "c", Value: "foo%0d%0aSet-Cookie: admin=1", Where: "query"},
		{Name: "l", Value: "*)(uid=*))(|(uid=*", Where: "query"},
		{Name: "xp", Value: "' or '1'='1' | //user", Where: "query"},
		{Name: "pt", Value: "../../../../etc/passwd", Where: "query"},
		{Name: "ex", Value: "${T(java.lang.Runtime).getRuntime().exec('id')}", Where: "query"},
		{Name: "file", Value: "shell.php.jpg", Where: "file"},
	}

	policies := map[string]ModulePolicy{
		"sqli":           {Mode: "block", Level: "medium"},
		"xss":            {Mode: "off", Level: "medium"}, // disabled -> must not fire
		"crlf":           {Mode: "block", Level: "medium"},
		"ldap":           {Mode: "observe", Level: "medium"},
		"xpath":          {Mode: "block", Level: "medium"},
		"path_traversal": {Mode: "block", Level: "high"},
		"expr_injection": {Mode: "block", Level: "high"},
		"file_upload":    {Mode: "block", Level: "high"},
		"csrf":           {Mode: "observe", Level: "medium"},
	}

	hits := EvaluateModules(args, "POST", "app.example.com", hdr, policies)
	got := map[string]string{}
	for _, h := range hits {
		got[h.ModuleID] = h.Action
	}

	if got["xss"] != "" {
		t.Fatalf("xss was off but still fired: %+v", hits)
	}
	for _, want := range []struct{ id, act string }{
		{"sqli", "block"},
		{"crlf", "block"},
		{"ldap", "observe"},
		{"xpath", "block"},
		{"path_traversal", "block"},
		{"expr_injection", "block"},
		{"file_upload", "block"},
		{"csrf", "observe"},
	} {
		if got[want.id] != want.act {
			t.Fatalf("module %s expected action %q, got %q (all=%v)", want.id, want.act, got[want.id], got)
		}
	}
}
