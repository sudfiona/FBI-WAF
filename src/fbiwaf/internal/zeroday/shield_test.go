package zeroday

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestZeroDaySixLayerSignatureIndependentDefense(t *testing.T) {
	sh := NewShield(DefaultConfig())

	// 1) Normal business JSON request passes cleanly (zero FP)
	goodReq := httptest.NewRequest(http.MethodPost, "http://shop.test/api/v1/order?page=1", bytes.NewReader([]byte(`{"item":"phone","qty":2,"note":"正常业务下单"}`)))
	goodReq.Header.Set("Content-Type", "application/json")
	if v := sh.EvaluateInbound(goodReq, []byte(`{"item":"phone","qty":2,"note":"正常业务下单"}`)); v.Blocked {
		t.Fatalf("benign request should pass, got %+v", v)
	}

	// 2) Layer 1: Path parser differential (/..;/) & X-Original-URL spoofing blocked
	rDiff := httptest.NewRequest(http.MethodGet, "http://shop.test/public/..;/admin/panel", nil)
	if v := sh.EvaluateInbound(rDiff, nil); !v.Blocked || v.Findings[0].Layer != "parser_diff" {
		t.Fatalf("expected parser_diff block, got %+v", v)
	}
	rHdr := httptest.NewRequest(http.MethodGet, "http://shop.test/public", nil)
	rHdr.Header.Set("X-Original-URL", "/admin/secret")
	if v := sh.EvaluateInbound(rHdr, nil); !v.Blocked || v.Findings[0].RuleID != "0day/routing_override_header" {
		t.Fatalf("expected routing override block, got %+v", v)
	}

	// 3) Layer 2: Double-encoding evasion blocked
	rEnc := httptest.NewRequest(http.MethodGet, "http://shop.test/files?p=%252e%252e%252fconfig", nil)
	if v := sh.EvaluateInbound(rEnc, nil); !v.Blocked {
		t.Fatalf("expected encoding_evasion block, got %+v", v)
	}

	// 4) Layer 3: Untrusted Java serialization MIME & binary magic blocked
	rMime := httptest.NewRequest(http.MethodPost, "http://shop.test/api/rpc", nil)
	rMime.Header.Set("Content-Type", "application/x-java-serialized-object")
	if v := sh.EvaluateInbound(rMime, []byte{0xac, 0xed, 0x00, 0x05, 0x73, 0x72}); !v.Blocked || v.Findings[0].Layer != "content_type" {
		t.Fatalf("expected content_type block, got %+v", v)
	}

	// 5) Layer 4: Universal gadget chain & prototype pollution blocked (CVE-agnostic)
	protoBody := []byte(`{"__proto__":{"isAdmin":true}}`)
	rProto := httptest.NewRequest(http.MethodPost, "http://shop.test/api/settings", bytes.NewReader(protoBody))
	rProto.Header.Set("Content-Type", "application/json")
	if v := sh.EvaluateInbound(rProto, protoBody); !v.Blocked || v.Findings[0].Layer != "gadget_chain" {
		t.Fatalf("expected gadget_chain block on prototype pollution, got %+v", v)
	}

	// 6) Layer 5: Positive JSON depth limit defeats parser stack-overflow 0day
	deep := []byte(strings.Repeat(`{"a":`, 24) + `1` + strings.Repeat(`}`, 24))
	rDeep := httptest.NewRequest(http.MethodPost, "http://shop.test/api/json", bytes.NewReader(deep))
	rDeep.Header.Set("Content-Type", "application/json")
	if v := sh.EvaluateInbound(rDeep, deep); !v.Blocked || v.Findings[0].Layer != "positive_schema" {
		t.Fatalf("expected positive_schema JSON depth block, got %+v", v)
	}

	// 7) Layer 6: Outbound exploit-result kill-switch blocks RCE/passwd dump
	if v := sh.EvaluateOutbound([]byte("uid=0(root) gid=0(root) groups=0(root)")); !v.Blocked || v.Findings[0].Layer != "egress_killswitch" {
		t.Fatalf("expected egress_killswitch block, got %+v", v)
	}
	if v := sh.EvaluateOutbound([]byte("<html><body>Normal page content</body></html>")); v.Blocked {
		t.Fatalf("benign HTML response should pass egress check, got %+v", v)
	}

	// 8) Zero-FP regression: harmless double-encoded space/plus/ASCII letters in query must NOT false-positive
	benignEnc := httptest.NewRequest(http.MethodGet, "http://shop.test/search?q=plain%2520text&tag=a%252Bb&code=%2550RIVATE", nil)
	if v := sh.EvaluateInbound(benignEnc, nil); v.Blocked {
		t.Fatalf("harmless double-encoded ASCII/space should not false-positive, got %+v", v)
	}

	// 9) Independence check: L5 MaxParams must still enforce even when L1 BlockParserDifferentials is disabled
	cfgNoL1 := DefaultConfig()
	cfgNoL1.BlockParserDifferentials = false
	cfgNoL1.MaxParams = 2
	shNoL1 := NewShield(cfgNoL1)
	manyParams := httptest.NewRequest(http.MethodGet, "http://shop.test/list?a=1&b=2&c=3", nil)
	if v := shNoL1.EvaluateInbound(manyParams, nil); !v.Blocked || v.Findings[0].RuleID != "0day/param_count_limit" {
		t.Fatalf("expected L5 param_count_limit even with L1 disabled, got %+v", v)
	}
}
