package rpc

import (
	"reflect"
	"testing"
	"unicode/utf8"

	"fbiwaf/internal/fusion"
	"google.golang.org/protobuf/proto"
)

func TestEvidenceExtraInvalidKeyCollisions(t *testing.T) {
	input := map[string]string{
		"\xff":             "first",
		"\xfe":             "second",
		"\ufffd":           "real replacement",
		"invalid-utf8:ff":  "valid prefix",
		"invalid-utf8:ff#": "valid suffix",
		"invalid-utf8:fe":  "another prefix",
		"rule_id":          "918180",
		"界\x00":            "valid Unicode and NUL",
	}
	original := make(map[string]string, len(input))
	for key, value := range input {
		original[key] = value
	}
	want := map[string]string{
		"invalid-utf8:ff##": "first",
		"invalid-utf8:fe#":  "second",
		"\ufffd":            "real replacement",
		"invalid-utf8:ff":   "valid prefix",
		"invalid-utf8:ff#":  "valid suffix",
		"invalid-utf8:fe":   "another prefix",
		"rule_id":           "918180",
		"界\x00":             "valid Unicode and NUL",
	}
	for i := 0; i < 20; i++ {
		got := toEvidence(fusion.Evidence{Extra: input})
		if !reflect.DeepEqual(got.Extra, want) {
			t.Fatalf("lost identity or entry: got=%q want=%q", got.Extra, want)
		}
		if _, err := proto.Marshal(got); err != nil {
			t.Fatal(err)
		}
		for key := range got.Extra {
			if !utf8.ValidString(key) {
				t.Fatal("invalid UTF-8 key survived conversion")
			}
		}
		got.Extra["rule_id"] = "output only"
		if !reflect.DeepEqual(input, original) {
			t.Fatal("conversion aliases input map")
		}
	}
}
