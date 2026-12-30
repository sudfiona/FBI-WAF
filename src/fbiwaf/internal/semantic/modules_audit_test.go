package semantic

import (
	"net/http"
	"testing"
)

// TestAll15SemanticModulesCapabilityMatrix verifies that EVERY ONE of the 15
// canonical semantic attack modules actually detects and blocks its attack class
// (no mismatched/dead modules).
func TestAll15SemanticModulesCapabilityMatrix(t *testing.T) {
	allBlock := map[string]ModulePolicy{
		"sqli":            {Mode: "block", Level: "medium"},
		"xss":             {Mode: "block", Level: "medium"},
		"rce":             {Mode: "block", Level: "medium"},
		"file_upload":     {Mode: "block", Level: "medium"},
		"lfi":             {Mode: "block", Level: "medium"},
		"ssrf":            {Mode: "block", Level: "medium"},
		"deserialization": {Mode: "block", Level: "medium"},
		"xxe":             {Mode: "block", Level: "medium"},
		"csrf":            {Mode: "block", Level: "medium"},
		"crlf":            {Mode: "block", Level: "medium"},
		"ldap":            {Mode: "block", Level: "medium"},
		"xpath":           {Mode: "block", Level: "medium"},
		"path_traversal":  {Mode: "block", Level: "medium"},
		"webshell":        {Mode: "block", Level: "medium"},
		"expr_injection":  {Mode: "block", Level: "medium"},
	}

	cases := []struct {
		module string
		method string
		host   string
		hdr    http.Header
		args   []Arg
	}{
		{"sqli", "GET", "app.local", http.Header{}, []Arg{{Name: "id", Value: "1' UNION SELECT 1,2,3--", Where: "query"}}},
		{"xss", "GET", "app.local", http.Header{}, []Arg{{Name: "q", Value: "<svg onload=alert(1)>", Where: "query"}}},
		{"rce", "GET", "app.local", http.Header{}, []Arg{{Name: "cmd", Value: "1; cat /etc/passwd", Where: "query"}}},
		{"file_upload", "POST", "app.local", http.Header{}, []Arg{{Name: "avatar", Value: "shell.php", Where: "multipart"}}},
		{"file_upload", "POST", "app.local", http.Header{}, []Arg{{Name: "doc", Value: "<?php system($_GET['c']); ?>", Where: "multipart"}}},
		{"lfi", "GET", "app.local", http.Header{}, []Arg{{Name: "page", Value: "php://filter/convert.base64-encode/resource=index.php", Where: "query"}}},
		{"ssrf", "GET", "app.local", http.Header{}, []Arg{{Name: "url", Value: "http://169.254.169.254/latest/meta-data/", Where: "query"}}},
		{"deserialization", "POST", "app.local", http.Header{}, []Arg{{Name: "data", Value: "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==", Where: "body"}}},
		{"xxe", "POST", "app.local", http.Header{}, []Arg{{Name: "xml", Value: `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>`, Where: "body"}}},
		{"csrf", "POST", "app.local", http.Header{"Origin": []string{"https://evil.example"}}, nil},
		{"crlf", "GET", "app.local", http.Header{}, []Arg{{Name: "next", Value: "ok%0d%0aSet-Cookie: admin=1", Where: "query"}}},
		{"ldap", "GET", "app.local", http.Header{}, []Arg{{Name: "user", Value: "*)(uid=*))(|(uid=*", Where: "query"}}},
		{"xpath", "GET", "app.local", http.Header{}, []Arg{{Name: "name", Value: "' or '1'='1", Where: "query"}}},
		{"path_traversal", "GET", "app.local", http.Header{}, []Arg{{Name: "f", Value: "../../../../etc/passwd", Where: "query"}}},
		{"webshell", "POST", "app.local", http.Header{}, []Arg{{Name: "c", Value: "eval(base64_decode($_POST['x']))", Where: "post"}}},
		{"expr_injection", "GET", "app.local", http.Header{}, []Arg{{Name: "e", Value: "${T(java.lang.Runtime).getRuntime().exec('id')}", Where: "query"}}},
	}

	for _, tc := range cases {
		hits := EvaluateModules(tc.args, tc.method, tc.host, tc.hdr, allBlock)
		matched := false
		for _, h := range hits {
			if h.ModuleID == tc.module && h.Action == "block" {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("module %q FAILED to detect/block payload (args=%+v method=%s hdr=%+v), got hits=%+v", tc.module, tc.args, tc.method, tc.hdr, hits)
		}
	}
}
