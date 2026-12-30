package rules

import (
	"fmt"
	"reflect"
	"testing"

	"fbiwaf/internal/tx"
)

func bodyViewTransaction() *tx.Transaction {
	tr := tx.New()
	tr.Body = []byte("private-body")
	tr.Args.Add("shared", "query", "get")
	tr.Args.Add("shared", "form", "post")
	tr.Args.Add("json-name", "json", "json")
	tr.Args.Add("upload", "file.php", "multipart")
	tr.Args.Add("session", "cookie", "cookie")
	tr.Args.Add("header", "header", "header")
	tr.Files["upload"] = []string{"file.php"}
	return tr
}

func TestCtlBodyVariableView(t *testing.T) {
	e := New(Options{})
	for _, off := range []bool{false, true} {
		for _, row := range []struct {
			name    string
			on, off []string
		}{
			{"REQUEST_BODY", []string{"private-body"}, nil},
			{"REQUEST_BODY_LENGTH", []string{"12"}, nil},
			{"ARGS", []string{"query", "form", "json", "file.php", "cookie", "header"}, []string{"query", "cookie", "header"}},
			{"ARGS_NAMES", []string{"header", "json-name", "session", "shared", "upload"}, []string{"header", "session", "shared"}},
			{"ARGS_COUNT", []string{"6"}, []string{"3"}},
			{"ARGS_POST", []string{"form"}, nil},
			{"ARGS_GET", []string{"query"}, []string{"query"}},
			{"ARGS_COOKIES", []string{"cookie"}, []string{"cookie"}},
			{"FILES", []string{"upload"}, nil},
			{"FILES_NAMES", []string{"file.php"}, nil},
			{"FILES_SIZES", []string{"1"}, nil},
		} {
			t.Run(fmt.Sprintf("%s/off=%t", row.name, off), func(t *testing.T) {
				tr := bodyViewTransaction()
				tr.BodyAccessOff = off
				want := row.on
				if off {
					want = row.off
				}
				got := e.getVar(tr, VarSpec{Name: row.name})
				if !reflect.DeepEqual(got, want) && !(len(got) == 0 && len(want) == 0) {
					t.Fatalf("got %q want %q", got, want)
				}
				if string(tr.Body) != "private-body" || len(tr.Args.All) != 6 || tr.Files["upload"][0] != "file.php" {
					t.Fatal("visibility mutated source request")
				}
			})
		}
	}
}

func TestCtlBodyCachedViewAndCount(t *testing.T) {
	e := New(Options{})
	r := &Rule{}
	for _, countFirst := range []bool{false, true} {
		t.Run(fmt.Sprint(countFirst), func(t *testing.T) {
			tr := bodyViewTransaction()
			for _, state := range []struct {
				off    bool
				count  string
				values []string
			}{
				{false, "6", []string{"query", "form", "json", "file.php", "cookie", "header"}},
				{true, "3", []string{"query", "cookie", "header"}},
				{false, "6", []string{"query", "form", "json", "file.php", "cookie", "header"}},
			} {
				tr.BodyAccessOff = state.off
				for _, count := range []bool{countFirst, !countFirst} {
					want := state.values
					if count {
						want = []string{state.count}
					}
					if got := e.valuesFor(tr, VarSpec{Name: "ARGS", Count: count}, r); !reflect.DeepEqual(got, want) {
						t.Fatalf("off=%t count=%t got %q want %q", state.off, count, got, want)
					}
				}
			}
		})
	}
}

func TestCtlBodyActionsAndMacros(t *testing.T) {
	for _, detect := range []bool{false, true} {
		for _, off := range []string{"Off", "0"} {
			for _, on := range []string{"On", "1"} {
				t.Run(fmt.Sprintf("detect=%t/%s/%s", detect, off, on), func(t *testing.T) {
					e := chainEngine(t, fmt.Sprintf(`SecAction "id:warm,phase:1,noscore,setvar:tx.before=%%{REQUEST_BODY}"
SecAction "id:off,phase:1,noscore,ctl:requestBodyAccess=%s,setvar:tx.hidden=%%{REQUEST_BODY}"
SecRule REQUEST_BODY "@contains private" "id:leak,phase:1,noscore,setvar:tx.leak=yes"
SecAction "id:on,phase:2,noscore,ctl:requestBodyAccess=%s,setvar:tx.restored=%%{REQUEST_BODY}"
SecRule REQUEST_BODY "@contains private" "id:guard,phase:2,noscore,setvar:tx.guard=yes"`, off, on))
					tr := bodyViewTransaction()
					for phase := 1; phase <= 2; phase++ {
						if detect {
							e.Detect(tr, phase, nil)
						} else {
							e.Evaluate(tr, phase)
						}
					}
					if tr.BodyAccessOff || tr.GetTX("before") != "private-body" || tr.GetTX("hidden") != "" || tr.GetTX("restored") != "private-body" || tr.GetTX("leak") != "" || tr.GetTX("guard") != "yes" {
						t.Fatal("body toggle/macros did not follow ordered rule visibility")
					}
				})
			}
		}
	}
}

func TestCtlBodySemanticView(t *testing.T) {
	e := New(Options{Semantic: true, SemanticMinScore: 1})
	for _, where := range []string{"post", "json", "multipart", "get", "cookie"} {
		for _, off := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/off=%t", where, off), func(t *testing.T) {
				tr := tx.New()
				tr.BodyAccessOff = off
				tr.Args.Add("q", "1 UNION SELECT password FROM users--", where)
				e.EvaluateSemantic(tr)
				want := !off || where == "get" || where == "cookie"
				if (len(tr.Findings()) > 0) != want {
					t.Fatalf("findings=%v want detected=%t", tr.Findings(), want)
				}
			})
		}
	}
}
