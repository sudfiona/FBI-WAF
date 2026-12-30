package seclang

import "testing"

func TestCRS4CatalogAndMultiLinePCREAuditor(t *testing.T) {
	cat := NewCRS4Catalog()
	pol, fams := cat.Snapshot()
	if len(fams) != 19 {
		t.Fatalf("expected 19 canonical OWASP CRS 4.x families, got %d", len(fams))
	}
	if pol.ParanoiaLevel != 1 || pol.InboundThreshold != 5 {
		t.Fatalf("unexpected default CRS4 policy: %+v", pol)
	}

	updated := cat.UpdatePolicy(CRS4Policy{
		ParanoiaLevel:     3,
		InboundThreshold:  10,
		OutboundThreshold: 6,
		EnforcementMode:   "strict_crs_anomaly",
	}, map[string]bool{"943": false})
	if updated.ParanoiaLevel != 3 || updated.EnforcementMode != "strict_crs_anomaly" || cat.ActiveCount() != 18 {
		t.Fatalf("unexpected updated CRS4 state: %+v active=%d", updated, cat.ActiveCount())
	}

	// Multi-line backslash continuation + PCRE2 lookahead explicit L2 reporting
	snippet := `
# Multi-line CRS rule
SecRule ARGS "@rx (?=foo)bar" \
    "id:942999,phase:2,block,t:none,t:urlDecodeUni,msg:'test pcre2'"
SecRule REQUEST_URI "@contains /admin" "id:100001,phase:1,deny,status:403"
`
	rep := AnalyzeSecLang(snippet)
	if rep.TotalDirectives != 2 || !rep.CanImport {
		t.Fatalf("expected 2 logical directives and CanImport=true, got %+v", rep)
	}
	if rep.L2Count != 1 || rep.L1Count != 1 {
		t.Fatalf("expected 1 L2 (PCRE lookahead) + 1 L1, got L1=%d L2=%d L3=%d findings=%+v", rep.L1Count, rep.L2Count, rep.L3Count, rep.Findings)
	}
}
