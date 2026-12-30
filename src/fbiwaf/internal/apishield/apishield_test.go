package apishield

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func makeTestJWT(hdr, claims map[string]any, secret string) string {
	hb, _ := json.Marshal(hdr)
	cb, _ := json.Marshal(claims)
	p1 := base64.RawURLEncoding.EncodeToString(hb)
	p2 := base64.RawURLEncoding.EncodeToString(cb)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(p1 + "." + p2))
	p3 := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return p1 + "." + p2 + "." + p3
}

func TestGraphQLDepthAliasBatchIntrospection(t *testing.T) {
	sh := New(Config{
		Enabled:                true,
		GraphQLMaxDepth:        3,
		GraphQLMaxAliases:      2,
		GraphQLMaxBatch:        2,
		GraphQLBlockIntrospect: true,
	})
	now := time.Now()

	// 1. Safe query allowed
	safeBody := []byte(`{"query":"{ user { id name } }"}`)
	req := httptest.NewRequest(http.MethodPost, "http://api.local/graphql", bytes.NewReader(safeBody))
	req.Header.Set("Content-Type", "application/json")
	if f, blk := sh.Inspect(req, safeBody, now); f != nil || blk {
		t.Fatalf("safe query should pass, got %+v", f)
	}

	// 2. Depth > 3 blocked
	deepBody := []byte(`{"query":"{ a { b { c { d } } } }"}`)
	if f, blk := sh.Inspect(req, deepBody, now); !blk || f == nil || f.RuleID != "apishield/graphql_depth_limit" {
		t.Fatalf("deep query should block, got %+v blk=%v", f, blk)
	}

	// 3. Alias batching brute-force blocked
	aliasBody := []byte(`{"query":"{ a1: login a2: login a3: login }"}`)
	if f, blk := sh.Inspect(req, aliasBody, now); !blk || f == nil || f.RuleID != "apishield/graphql_alias_limit" {
		t.Fatalf("alias flood should block, got %+v blk=%v", f, blk)
	}

	// 4. Batch array > 2 blocked
	batchBody := []byte(`[{"query":"{ a }"},{"query":"{ b }"},{"query":"{ c }"}]`)
	if f, blk := sh.Inspect(req, batchBody, now); !blk || f == nil || f.RuleID != "apishield/graphql_batch_limit" {
		t.Fatalf("batch flood should block, got %+v blk=%v", f, blk)
	}

	// 5. Introspection blocked
	introBody := []byte(`{"query":"{ __schema { types { name } } }"}`)
	if f, blk := sh.Inspect(req, introBody, now); !blk || f == nil || f.RuleID != "apishield/graphql_introspection" {
		t.Fatalf("introspection should block, got %+v blk=%v", f, blk)
	}
}

func TestJWTSecurityAndSchemaAndShadowDiscovery(t *testing.T) {
	const secret = "jwt-hmac-test-secret-key"
	sh := New(Config{
		Enabled:            true,
		JWTValidate:        true,
		JWTHMACSecret:      secret,
		JWTRequiredIssuer:  "auth.example",
		MaxJSONDepth:       4,
		StrictSchema:       true,
		DiscoverShadowAPIs: true,
		AllowedEndpoints: []EndpointDef{
			{Method: "GET", PathPrefix: "/api/v1/orders", RequireAuth: true},
			{Method: "POST", PathPrefix: "/api/v1/orders", RequireAuth: true, ContentType: []string{"application/json"}},
		},
	})
	now := time.Now()

	// 1. alg:none attack blocked
	algNone := makeTestJWT(map[string]any{"alg": "none"}, map[string]any{"iss": "auth.example"}, secret)
	req := httptest.NewRequest(http.MethodGet, "http://api.local/api/v1/orders/12345", nil)
	req.Header.Set("Authorization", "Bearer "+algNone)
	if f, blk := sh.Inspect(req, nil, now); !blk || f == nil || f.RuleID != "apishield/jwt_alg_none" {
		t.Fatalf("alg=none must be blocked, got %+v", f)
	}

	// 2. jku SSRF header injection blocked
	jkuTok := makeTestJWT(map[string]any{"alg": "HS256", "jku": "http://169.254.169.254/jwks.json"}, map[string]any{"iss": "auth.example"}, secret)
	req.Header.Set("Authorization", "Bearer "+jkuTok)
	if f, blk := sh.Inspect(req, nil, now); !blk || f == nil || f.RuleID != "apishield/jwt_header_injection" {
		t.Fatalf("jku injection must be blocked, got %+v", f)
	}

	// 3. kid path traversal blocked
	kidTok := makeTestJWT(map[string]any{"alg": "HS256", "kid": "../../etc/passwd"}, map[string]any{"iss": "auth.example"}, secret)
	req.Header.Set("Authorization", "Bearer "+kidTok)
	if f, blk := sh.Inspect(req, nil, now); !blk || f == nil || f.RuleID != "apishield/jwt_kid_injection" {
		t.Fatalf("kid traversal must be blocked, got %+v", f)
	}

	// 4. Valid HMAC JWT passes documented endpoint
	validTok := makeTestJWT(map[string]any{"alg": "HS256"}, map[string]any{"iss": "auth.example", "exp": now.Add(time.Hour).Unix()}, secret)
	req.Header.Set("Authorization", "Bearer "+validTok)
	if f, blk := sh.Inspect(req, nil, now); f != nil || blk {
		t.Fatalf("valid JWT should pass, got %+v", f)
	}

	// 5. Forged HMAC signature blocked
	forged := validTok[:len(validTok)-2] + "AA"
	req.Header.Set("Authorization", "Bearer "+forged)
	if f, blk := sh.Inspect(req, nil, now); !blk || f == nil || f.RuleID != "apishield/jwt_invalid_sig" {
		t.Fatalf("forged JWT signature must be blocked, got %+v", f)
	}

	// 6. Undocumented shadow API blocked + recorded in discovery inventory
	shadowReq := httptest.NewRequest(http.MethodGet, "http://api.local/api/v1/debug-export/999", nil)
	shadowReq.Header.Set("Authorization", "Bearer "+validTok)
	if f, blk := sh.Inspect(shadowReq, nil, now); !blk || f == nil || f.RuleID != "apishield/shadow_api" {
		t.Fatalf("shadow API must be blocked in strict mode, got %+v", f)
	}

	// 7. JSON nesting DoS blocked
	deepJSON := []byte(strings.Repeat(`{"a":`, 6) + "1" + strings.Repeat("}", 6))
	postReq := httptest.NewRequest(http.MethodPost, "http://api.local/api/v1/orders", bytes.NewReader(deepJSON))
	postReq.Header.Set("Authorization", "Bearer "+validTok)
	postReq.Header.Set("Content-Type", "application/json")
	if f, blk := sh.Inspect(postReq, deepJSON, now); !blk || f == nil || f.RuleID != "apishield/json_depth_exceeded" {
		t.Fatalf("deep JSON DoS must be blocked, got %+v", f)
	}

	st := sh.Stats()
	if st.DiscoveredCount < 2 || st.ShadowCount < 1 {
		t.Fatalf("expected discovered>=2 and shadow>=1, got %+v", st)
	}
}
