package rules

import (
	"fmt"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestNoneTransformResetsDeclarations(t *testing.T) {
	for _, tc := range []struct{ actions, input, want, key string }{
		{"", "AbC", "AbC", ""},
		{",t:lowercase", "AbC", "abc", "lowercase"},
		{",t:lowercase,t:none", "AbC", "AbC", ""},
		{",t:urldecode,t:none", "%41", "%41", ""},
		{",t:lowercase,T:NoNe,t:uppercase", "AbC", "ABC", "uppercase"},
		{",t:urldecode,t:none,t:urldecode", "%2541", "%41", "urldecode"},
		{",t:none,t:lowercase,t:none,t:none", "AbC", "AbC", ""},
		{",t:none,t:lowercase,t:none,t:hexencode", "AbC", "416243", "hexencode"},
	} {
		rs, errs := ParseFile("none.conf", `SecRule ARGS:q "@unconditionalMatch" "id:none,phase:2`+tc.actions+`"`)
		if len(rs) != 1 || len(errs) != 0 {
			t.Fatalf("actions=%q roots=%d errors=%v", tc.actions, len(rs), errs)
		}
		r := rs[0]
		if got := ApplyTransforms(r.T, tc.input); got != tc.want || r.TKey != tc.key || strings.Join(r.T, ",") != tc.key {
			t.Errorf("actions=%q output=%q want=%q T=%q key=%q wantKey=%q", tc.actions, got, tc.want, r.T, r.TKey, tc.key)
		}
		// Re-finalizing must not alter the declarations or the effective chain.
		before := fmt.Sprint(r.Actions)
		r.finalize()
		if fmt.Sprint(r.Actions) != before || r.TKey != tc.key {
			t.Errorf("finalize changed declarations/effective key: %+v", r)
		}
	}
}

func TestNoneTransformCacheAndChainIsolation(t *testing.T) {
	for _, detect := range []bool{false, true} {
		e := New(Options{})
		e.Load(map[string]string{"none.conf": `SecRule ARGS:q "@streq abc" "id:lower,phase:2,t:lowercase,pass,noscore,setvar:tx.lower=1"
SecRule ARGS:q "@streq AbC" "id:reset,phase:2,t:lowercase,t:none,pass,noscore,setvar:tx.reset=1"
SecRule ARGS:q "@streq abc" "id:bad,phase:2,t:lowercase,t:none,pass,noscore,setvar:tx.leak=1"
SecRule ARGS:q "@streq abc" "id:chain,phase:2,t:lowercase,pass,noscore,chain,setvar:tx.chain=1"
SecRule ARGS:q "@streq AbC" "t:lowercase,t:none"`})
		if errs := e.Stats().Errors; len(errs) != 0 {
			t.Fatal(errs)
		}
		tr := tx.New()
		tr.Args.Add("q", "AbC", "get")
		if detect {
			e.Detect(tr, 2, nil)
		} else {
			e.Evaluate(tr, 2)
		}
		if tr.GetTX("lower") != "1" || tr.GetTX("reset") != "1" || tr.GetTX("chain") != "1" || tr.GetTX("leak") != "" || len(tr.Findings()) != 3 {
			t.Errorf("detect=%t TX=%v findings=%v", detect, tr.TX, tr.Findings())
		}
	}
}
