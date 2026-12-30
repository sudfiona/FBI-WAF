package semantic

import "testing"

func TestSQLAndXSSLexicalASTAccuracyAndLowFP(t *testing.T) {
	// 1) Comment-obfuscated SQL structure is unwrapped and caught by SQL AST
	obfSQL := "1 /*!50000UNION*/ /*pad*/ /*!50000SELECT*/ 1,2,3"
	sqlRep := AnalyzeSQLAST(obfSQL)
	if sqlRep.Score < 8 || !sqlRep.HasObfusc {
		t.Fatalf("expected high AST score + obfuscation flag, got %+v", sqlRep)
	}
	if hits := SQLi(obfSQL); len(hits) == 0 || hits[0].Score < 8 {
		t.Fatalf("expected SQLi() to score comment-obfuscated union high, got %+v", hits)
	}

	// 2) Natural prose with English/Chinese words must NOT trigger false positives
	benignProse := []string{
		"please select a plan from our annual catalog",
		"update your shipping address and order by priority",
		"请在页面中选择 select 或 union 集合说明文档",
		"a < 10 and b > 5 when onclick is mentioned in plain text",
	}
	for _, txt := range benignProse {
		if r := AnalyzeSQLAST(txt); r.Score >= 5 {
			t.Fatalf("SQL AST false positive on benign prose %q: %+v", txt, r)
		}
		if r := AnalyzeXSSAST(txt); r.Score >= 5 {
			t.Fatalf("XSS AST false positive on benign prose %q: %+v", txt, r)
		}
	}

	// 3) Slash-separated tag attribute and entity-encoded URI caught by HTML/DOM AST
	obfTag := `<svg/onload=handler()>`
	xssRep := AnalyzeXSSAST(obfTag)
	if xssRep.Score < 8 {
		t.Fatalf("expected high XSS AST score for slash-separated tag, got %+v", xssRep)
	}
	entityURI := `<a href="&#x6a;avascript:void(0)">link</a>`
	if r := AnalyzeXSSAST(entityURI); r.Score < 8 {
		t.Fatalf("expected high XSS AST score for entity-encoded URI, got %+v", r)
	}
}
