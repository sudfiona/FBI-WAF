package seclang

import "testing"

func TestAnalyzeSecLangLevels(t *testing.T) {
	conf := `
# OWASP CRS sample
SecRuleEngine On
SecRule ARGS "@rx union\s+select" "id:942100,phase:2,deny,status:403"
SecRule ARGS "@detectSQLi" "id:942101,phase:2,block"
SecRule ARGS "@rx test" "id:999001,phase:2,exec:/bin/sh"
SecRule ARGS "@rx off" "id:999002,phase:1,ctl:ruleEngine=Off"
SecCollectionTimeout 600
`
	rep := AnalyzeSecLang(conf)
	if rep.TotalDirectives != 6 {
		t.Fatalf("expected 6 directives, got %d", rep.TotalDirectives)
	}
	if rep.L1Count != 2 || rep.L2Count != 1 || rep.L3Count != 3 {
		t.Fatalf("unexpected counts L1=%d L2=%d L3=%d", rep.L1Count, rep.L2Count, rep.L3Count)
	}
	if rep.CanImport {
		t.Fatalf("expected CanImport=false when L3 findings exist")
	}
}

func TestAnalyzeSecLangCleanImport(t *testing.T) {
	conf := `
SecRuleEngine On
SecRequestBodyAccess On
SecRuleRemoveById 942100
SecRuleUpdateTargetById 942101 "!ARGS:password"
`
	rep := AnalyzeSecLang(conf)
	if !rep.CanImport || rep.L1Count != 4 || rep.L3Count != 0 {
		t.Fatalf("expected clean L1 import, got %+v", rep)
	}
}
