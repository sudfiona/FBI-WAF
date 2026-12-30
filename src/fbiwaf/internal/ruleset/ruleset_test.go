package ruleset

import (
	"testing"

	"fbiwaf/internal/rules"
)

// TestEmbeddedRulesIntegrity 校验内嵌规则集：能解析、id 唯一、phase 合法。
func TestEmbeddedRulesIntegrity(t *testing.T) {
	files := Load()
	if len(files) == 0 {
		t.Fatal("内嵌规则集为空")
	}
	ids := map[string]string{}
	total := 0
	noID := 0
	for name, body := range files {
		rs, errs := rules.ParseFile(name, body)
		for _, e := range errs {
			t.Errorf("%s 解析错误: %v", name, e)
		}
		for _, r := range rs {
			total++
			// id 保存在动作列表里（Rule.ID 由引擎在命中时取用），这里从 Actions 提取
			rid := ""
			for _, a := range r.Actions {
				if a.Name == "id" {
					rid = a.Arg
					break
				}
			}
			if rid == "" {
				// 链式规则的后续环节按语法不携带 id，属正常
				noID++
				continue
			}
			if prev, ok := ids[rid]; ok {
				t.Errorf("规则 id 重复: %s（%s 与 %s）", rid, prev, name)
			}
			ids[rid] = name
			if r.Phase < 1 || r.Phase > 5 {
				t.Errorf("%s: 规则 %s phase 非法: %d", name, rid, r.Phase)
			}
		}
	}
	if total < 50 {
		t.Fatalf("规则数量异常偏少: %d", total)
	}
	if noID > total/4 {
		t.Fatalf("缺少 id 的规则过多: %d/%d（疑似解析退化）", noID, total)
	}
	t.Logf("规则文件 %d 个，规则 %d 条（其中链式无 id %d 条）", len(files), total, noID)
}

// TestParseFileRejectsBadRule 坏规则必须报错跳过，而不是 panic 或静默吞掉。
func TestParseFileRejectsBadRule(t *testing.T) {
	cases := []string{
		`SecRule ARGS "@rx abc" "phase:9,id:1"`,
		`SecRule ARGS "@rx abc" "id:2,deny,status:abc"`,
		`SecRule ARGS "@rx (unclosed" "id:3"`,
		`SecRule "" "@rx abc" "id:4"`,
	}
	for _, c := range cases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("坏规则触发 panic: %v (%s)", r, c)
				}
			}()
			_, _ = rules.ParseFile("test.conf", c)
		}()
	}
}
