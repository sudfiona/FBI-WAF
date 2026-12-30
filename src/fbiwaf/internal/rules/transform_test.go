package rules

import (
	"strings"
	"testing"
)

// TestTransformNoPanic 变换链对畸形/超长输入不得 panic（曾因 NewReplacer 奇数参数 panic）。
func TestTransformNoPanic(t *testing.T) {
	names := []string{
		"urlDecode", "urlDecodeUni", "htmlDecode", "jsDecode", "lowercase", "trim",
		"compressWhitespace", "removeComments", "removeCommentsChar", "normalizePath",
		"normalizePathWin", "base64Decode", "hexDecode", "sqlHexDecode", "cmdLine",
		"length", "nonexistentTransform",
	}
	inputs := []string{
		"", "%", "%zz", "%u00", "/*", "*/", "/*abc", "--", "#", "&#x41;", "\\x41",
		"atob('AAAA')", "AAAA", "0x41", strings.Repeat("%41", 4000),
		strings.Repeat("<script>", 500), strings.Repeat("a", 100000),
	}
	for _, n := range names {
		for _, in := range inputs {
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("Transform(%q) 在输入 %q 上 panic: %v", n, clip(in), r)
					}
				}()
				_ = Transform(n, in)
			}()
		}
	}
}

// TestRemoveCommentsChar 修复过的变换：必须能正常运行且清掉注释符。
func TestRemoveCommentsChar(t *testing.T) {
	out := Transform("removecommentschar", "1/**/or/**/1=1")
	if strings.Contains(out, "/*") || strings.Contains(out, "*/") {
		t.Fatalf("注释符未被清除: %q", out)
	}
	if !strings.Contains(out, "or") {
		t.Fatalf("关键字被误删: %q", out)
	}
}

// TestApplyTransformsOrder 多变换串联不 panic 且长度有界。
func TestApplyTransformsOrder(t *testing.T) {
	in := "%2527%20or%201%3D1%2F%2A"
	out := ApplyTransforms([]string{"urldecodeuni", "urldecodeuni", "compresswhitespace"}, in)
	if len(out) > 4*len(in)+16 {
		t.Fatalf("变换输出膨胀异常: %d → %d", len(in), len(out))
	}
	if out == "" {
		t.Fatal("变换输出不应为空")
	}
}

func clip(s string) string {
	if len(s) > 24 {
		return s[:24] + "..."
	}
	return s
}
