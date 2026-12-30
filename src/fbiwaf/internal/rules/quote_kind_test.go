package rules

import (
	"reflect"
	"strings"
	"testing"

	"fbiwaf/internal/tx"
)

func TestQuoteKindSplitTop(t *testing.T) {
	for _, tc := range []struct {
		input string
		sep   byte
		want  []string
	}{
		{`msg:"can't,unknown",deny`, ',', []string{`msg:"can't,unknown"`, "deny"}},
		{`msg:'say "hi,unknown"',deny`, ',', []string{`msg:'say "hi,unknown"'`, "deny"}},
		{`ARGS:'say "hi|unknown"'|REQUEST_URI`, '|', []string{`ARGS:'say "hi|unknown"'`, "REQUEST_URI"}},
		{`"can't/unknown"/target/replacement`, '/', []string{`"can't/unknown"`, "target", "replacement"}},
		{`msg:"can't,unknown",setvar:tx.text='say "hi,unknown"',deny`, ',', []string{`msg:"can't,unknown"`, `setvar:tx.text='say "hi,unknown"'`, "deny"}},
		{`msg:'a\'b,c',deny`, ',', []string{`msg:'a\'b,c'`, "deny"}},
		{`msg:"a\"b,c",deny`, ',', []string{`msg:"a\"b,c"`, "deny"}},
		{`msg:'a\\',deny`, ',', []string{`msg:'a\\'`, "deny"}},
		{` first , 'a,b' , last `, ',', []string{"first", "'a,b'", "last"}},
	} {
		t.Run(tc.input, func(t *testing.T) {
			if got := splitTop(tc.input, tc.sep); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got=%q want=%q", got, tc.want)
			}
		})
	}
}

func TestQuoteKindRuleActions(t *testing.T) {
	for _, literal := range []struct{ raw, value string }{
		{`"can't,unknown"`, "can't,unknown"},
		{`'say "hi,unknown"'`, `say "hi,unknown"`},
	} {
		for _, directive := range []string{"SecRule ARGS:q \"@streq hit\" ", "SecAction "} {
			for _, detect := range []bool{false, true} {
				source := directive + `[id:quoted,phase:2,noscore,msg:` + literal.raw + `,setvar:tx.copy=` + literal.raw + `]` + "\n" + `SecRule TX:copy "@streq hit" "id:unused,phase:2,deny"`
				e := New(Options{})
				e.Load(map[string]string{"quote.conf": source})
				if st := e.Stats(); len(st.Errors) != 0 || st.Rules != 2 {
					t.Fatalf("source=%s stats=%+v", source, st)
				}
				tr := tx.New()
				tr.Args.Add("q", "hit", "get")
				if detect {
					e.Detect(tr, 2, nil)
				} else {
					e.Evaluate(tr, 2)
				}
				if tr.GetTX("copy") != literal.value || tr.Msg != literal.value || len(tr.Findings()) != 1 || tr.Action != "" {
					t.Errorf("detect=%t source=%s TX=%v msg=%q findings=%+v action=%s", detect, source, tr.TX, tr.Msg, tr.Findings(), tr.Action)
				}
				_, errs := ParseFile("unknown.conf", directive+`[id:bad,phase:2,msg:`+literal.raw+`,unknown]`)
				if len(errs) != 1 || !strings.Contains(errs[0].Error(), `unsupported action "unknown"`) {
					t.Errorf("actual outside unknown action errors=%v", errs)
				}
			}
		}
	}
}

func TestQuoteKindVariableSelection(t *testing.T) {
	source := `SecRule ARGS:'say "hi|there"'|ARGS:guard "@streq blocked" "id:quoted-var,phase:2,deny"`
	e := New(Options{})
	e.Load(map[string]string{"quote-vars.conf": source})
	if st := e.Stats(); len(st.Errors) != 0 || st.Rules != 1 {
		t.Fatalf("stats=%+v", st)
	}
	for _, detect := range []bool{false, true} {
		tr := tx.New()
		tr.Args.Add(`say "hi|there"`, "blocked", "get")
		if detect {
			e.Detect(tr, 2, nil)
		} else {
			e.Evaluate(tr, 2)
		}
		if tr.RuleID != "quoted-var" || tr.Action != "deny" || len(tr.Findings()) != 1 {
			t.Errorf("detect=%t action=%q findings=%+v", detect, tr.Action, tr.Findings())
		}
	}
}

func TestQuoteKindSetVarWrappers(t *testing.T) {
	e := New(Options{})
	for _, tc := range []struct{ raw, want string }{
		{`'say "hi"'`, `say "hi"`},
		{`"can't'"`, "can't'"},
		{`"'inner'"`, `'inner'`},
		{`'"inner"'`, `"inner"`},
		{`tail"`, `tail"`},
		{`tail'`, `tail'`},
		{`"head`, `"head`},
		{`''`, ""},
		{`""`, ""},
		{`plain`, "plain"},
	} {
		tr := tx.New()
		e.applySetVar(tr, "tx.value="+tc.raw)
		if got := tr.GetTX("value"); got != tc.want {
			t.Errorf("raw=%q got=%q want=%q", tc.raw, got, tc.want)
		}
	}
	tr := tx.New()
	for _, assignment := range []string{`tx.total='10'`, `tx.total=+"3"`, `tx.total=-'2'`} {
		e.applySetVar(tr, assignment)
	}
	if got := tr.GetTX("total"); got != "11" {
		t.Errorf("arithmetic got=%q", got)
	}
}
