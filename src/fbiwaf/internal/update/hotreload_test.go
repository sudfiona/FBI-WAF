package update

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fbiwaf/internal/rules"
	"fbiwaf/internal/subscribe"
	"fbiwaf/internal/tx"
)

// denyRule renders the smallest phase-1 deny rule the engine understands, used
// to prove that a reload actually swaps the live rule set.
func denyRule(id, marker string) string {
	return "SecRule REQUEST_URI \"@contains " + marker + "\" \"id:" + id + ",phase:1,deny,status:403,msg:hot-" + marker + "\"\n"
}

// ruleHit evaluates one request through the engine the way the data plane does
// and reports whether a rule denied it.
func ruleHit(t *testing.T, eng *rules.Engine, uri string) bool {
	t.Helper()
	tr := tx.New()
	tr.SiteID = "hotreload"
	tr.Method = http.MethodGet
	tr.Path = uri
	tr.RequestURI = uri
	tr.Header = http.Header{}
	eng.Evaluate(tr, 1)
	eng.Evaluate(tr, 2)
	return tr.Action == "deny"
}

// TestHotReloadInPlaceWithoutRestart is the HOTRELOAD gate. The engine keeps
// running in this process (same pid before and after), the updater writes a new
// rules version into the configured live directory, and the OnApplied hook
// re-reads that directory and calls the very same rules.Engine.Load the admin
// POST /api/reload handler calls. The same request then hits the new rule.
func TestHotReloadInPlaceWithoutRestart(t *testing.T) {
	root := t.TempDir()
	live := filepath.Join(root, "live") // Options.RulesDir: what the host reads
	feed1 := filepath.Join(root, "feed1")
	feed2 := filepath.Join(root, "feed2")

	feedFiles := func(body string) []feedFile {
		return []feedFile{
			{id: "rules-20-attack", url: "files/rules-20-attack.conf", kind: subscribe.KindRules, body: body},
			{id: "semantic-features", url: "files/semantic-features.json", kind: subscribe.KindSemantic, body: "{\"weight\":1}\n"},
			{id: "ip-lists", url: "files/ip-lists.txt", kind: subscribe.KindBlacklist, body: "10.0.0.1\n"},
			{id: "challenge-pool", url: "files/challenge-pool.json", kind: subscribe.KindChallenge, body: "{\"pool\":[]}\n"},
		}
	}
	m1 := writeFeed(t, feed1, "2026.12.14-1", feedFiles(denyRule("910001", "/old-attack")), "")
	m2 := writeFeed(t, feed2, "2026.12.14-2", feedFiles(denyRule("910002", "/new-attack")), "")

	eng := rules.New(rules.Options{})

	// reloadLive is the host side of the contract: read the live directory and
	// hand the bodies to the engine. It is deliberately the same shape as
	// admin.handleReload (eng.Files() -> read -> eng.Load).
	reloadLive := func() int {
		t.Helper()
		entries, err := os.ReadDir(live)
		if err != nil {
			t.Fatalf("读取活文件目录: %v", err)
		}
		bodies := map[string]string{}
		for _, e := range entries {
			if e.IsDir() || !strings.HasPrefix(e.Name(), "rules") {
				continue
			}
			p := filepath.Join(live, e.Name())
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("读取 %s: %v", p, err)
			}
			bodies[p] = string(b)
		}
		if len(bodies) == 0 {
			t.Fatalf("活文件目录 %s 里没有规则文件", live)
		}
		eng.Load(bodies)
		return len(bodies)
	}

	newUpdater := func(manifest string) *Updater {
		t.Helper()
		up, err := New(Options{
			Root:      root,
			RulesDir:  live,
			Manifest:  manifest,
			Retries:   2,
			Backoff:   time.Millisecond,
			Logf:      func(string, ...any) {},
			OnApplied: func(Result) error { reloadLive(); return nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		return up
	}

	pidBefore := os.Getpid()

	// Version A: /old-attack is denied, /new-attack is allowed.
	resA, err := newUpdater(m1).Update(context.Background())
	if err != nil {
		t.Fatalf("第一次更新: %v", err)
	}
	if !strings.HasPrefix(resA.Version, "2026.12.14-1") {
		t.Fatalf("版本 A 不对: %s", resA.Version)
	}
	if got := len(eng.Stats().Files); got == 0 {
		t.Fatal("第一次 reload 后引擎没有任何规则文件")
	}
	if !ruleHit(t, eng, "/old-attack") {
		t.Fatal("版本 A 下 /old-attack 应该被拒")
	}
	if ruleHit(t, eng, "/new-attack") {
		t.Fatal("版本 A 下 /new-attack 不该被拒")
	}

	// Version B: same process, no restart, new rules active.
	resB, err := newUpdater(m2).Update(context.Background())
	if err != nil {
		t.Fatalf("第二次更新: %v", err)
	}
	if pidAfter := os.Getpid(); pidAfter != pidBefore {
		t.Fatalf("进程被重启了: pid %d -> %d", pidBefore, pidAfter)
	}
	if resB.Version == resA.Version {
		t.Fatalf("版本号没有变化: %s", resB.Version)
	}
	if !ruleHit(t, eng, "/new-attack") {
		t.Fatalf("版本 B 下 /new-attack 应该被拒（版本 %s -> %s，pid %d 不变）", resA.Version, resB.Version, pidBefore)
	}
	if ruleHit(t, eng, "/old-attack") {
		t.Fatal("版本 B 下 /old-attack 不该再被拒")
	}
	if st, err := newUpdater(m2).Status(); err != nil {
		t.Fatalf("Status: %v", err)
	} else if st.RulesDir != live {
		t.Fatalf("Status.RulesDir 应为 %s，实际 %s", live, st.RulesDir)
	}

	// The live directory is where the update landed, not <root>/current.
	body, err := os.ReadFile(filepath.Join(live, "rules-20-attack"))
	if err != nil {
		t.Fatalf("活文件目录里没有 rules-20-attack: %v", err)
	}
	if !strings.Contains(string(body), "/new-attack") {
		t.Fatalf("活文件不是新版本: %q", string(body))
	}
	if _, err := os.Stat(filepath.Join(root, "versions", resB.Version)); err != nil {
		t.Fatalf("版本快照目录缺失: %v", err)
	}
	t.Logf("HOTRELOAD 证据: 版本 %s -> %s，pid=%d 前后一致，/new-attack 命中新规则", resA.Version, resB.Version, pidBefore)
}
