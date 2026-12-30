package rpc

import (
	"reflect"
	"testing"

	"fbiwaf/internal/fusion"
	wafpb "fbiwaf/internal/pb"
	"google.golang.org/protobuf/proto"
)

func TestToEvidenceUTF8(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
	}{
		{"invalid_bytes", "A\xff\xfeB", "A\ufffdB"},
		{"valid_unicode_and_nul", "界é\x00B", "界é\x00B"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := fusion.Evidence{Source: fusion.ModuleRuleEngine, AttackType: tc.input, Confidence: .95, PayloadSnippet: tc.input, Reason: tc.input, Extra: map[string]string{"rule_id": "918180", "diagnostic": tc.input}}
			original := input
			original.Extra = map[string]string{"rule_id": "918180", "diagnostic": tc.input}
			got := toEvidence(input)
			want := &wafpb.Evidence{Source: wafpb.ModuleSource(fusion.ModuleRuleEngine), AttackType: tc.want, Confidence: .95, PayloadSnippet: tc.want, Reason: tc.want, Extra: map[string]string{"rule_id": "918180", "diagnostic": tc.want}}
			if !proto.Equal(got, want) {
				t.Errorf("converted evidence=%v want=%v", got, want)
			}
			if _, err := proto.Marshal(got); err != nil {
				t.Errorf("converted evidence cannot cross protobuf boundary: %v", err)
			}
			if !reflect.DeepEqual(input, original) {
				t.Errorf("conversion mutated original evidence: got=%#v want=%#v", input, original)
			}
			got.Extra["diagnostic"] = "changed output"
			if !reflect.DeepEqual(input, original) {
				t.Error("output Extra aliases original evidence")
			}
		})
	}
	if got := toEvidence(fusion.Evidence{}); got.Extra != nil {
		t.Errorf("nil Extra became nonnil: %#v", got.Extra)
	}
}

func TestToFinalUTF8(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
	}{
		{"invalid_bytes", "A\xff\xfeB", "A\ufffdB"},
		{"valid_unicode_and_nul", "界é\x00B", "界é\x00B"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := fusion.FinalVerdict{TraceID: tc.input, SiteID: tc.input, Verdict: fusion.Block, RiskLevel: fusion.RiskCritical, BlockReason: tc.input, BlockTTLSec: 0, Score: 5, Diagnostics: []string{tc.input, "valid diagnostic"}, Evidences: []fusion.Evidence{{PayloadSnippet: tc.input}}}
			original := input
			original.Diagnostics = append([]string(nil), input.Diagnostics...)
			original.Evidences = append([]fusion.Evidence(nil), input.Evidences...)
			got := toFinal(input)
			want := &wafpb.FinalVerdict{TraceId: tc.want, SiteId: tc.want, Verdict: wafpb.Verdict_VERDICT_BLOCK, RiskLevel: wafpb.RiskLevel(fusion.RiskCritical), BlockReason: tc.want, BlockTtlSec: 0, Score: 5, Diagnostics: []string{tc.want, "valid diagnostic"}, Evidences: []*wafpb.Evidence{{PayloadSnippet: tc.want}}}
			if !proto.Equal(got, want) {
				t.Errorf("converted final=%v want=%v", got, want)
			}
			if _, err := proto.Marshal(got); err != nil {
				t.Errorf("converted final cannot cross protobuf boundary: %v", err)
			}
			if !reflect.DeepEqual(input, original) {
				t.Errorf("conversion mutated original final: got=%#v want=%#v", input, original)
			}
			got.Diagnostics[0] = "changed output"
			if !reflect.DeepEqual(input, original) {
				t.Error("output Diagnostics aliases original final")
			}
		})
	}
}

func TestToResultUTF8(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
	}{
		{"invalid_bytes", "A\xff\xfeB", "A\ufffdB"},
		{"valid_unicode_and_nul", "界é\x00B", "界é\x00B"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			evidences := []fusion.Evidence{{PayloadSnippet: tc.input, Extra: map[string]string{"rule_id": "918180"}}}
			original := []fusion.Evidence{{PayloadSnippet: tc.input, Extra: map[string]string{"rule_id": "918180"}}}
			got := toResult(tc.input, fusion.ModuleRuleEngine, fusion.Observe, fusion.RiskCritical, .95, evidences)
			want := &wafpb.ModuleDetectResult{TraceId: tc.want, Source: wafpb.ModuleSource(fusion.ModuleRuleEngine), Verdict: wafpb.Verdict_VERDICT_OBSERVE, RiskLevel: wafpb.RiskLevel(fusion.RiskCritical), Confidence: .95, Evidences: []*wafpb.Evidence{{PayloadSnippet: tc.want, Extra: map[string]string{"rule_id": "918180"}}}}
			if !proto.Equal(got, want) {
				t.Errorf("converted result=%v want=%v", got, want)
			}
			if _, err := proto.Marshal(got); err != nil {
				t.Errorf("converted result cannot cross protobuf boundary: %v", err)
			}
			if !reflect.DeepEqual(evidences, original) {
				t.Error("conversion mutated original result evidence")
			}
			got.Evidences[0].Extra["rule_id"] = "changed output"
			if !reflect.DeepEqual(evidences, original) {
				t.Error("output result evidence aliases original")
			}
		})
	}
}
