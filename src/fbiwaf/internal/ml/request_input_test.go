package ml

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRequestInputPreservesRuntimeFormatAndFeatures(t *testing.T) {
	for _, tt := range []struct {
		name, uri string
		args      map[string]string
		body      []byte
		want      string
	}{
		{name: "empty body separator", uri: "/logo.png", want: "/logo.png\n"},
		{name: "body before sorted values", uri: "/submit", args: map[string]string{"z": "last", "a": "first"}, body: []byte("body"), want: "/submit\nbody\nfirst\nlast"},
		{name: "aggregated repeats retain order", uri: "/?tag=z&tag=a", args: map[string]string{"tag": "z, a"}, want: "/?tag=z&tag=a\n\nz, a"},
		{name: "unicode and literal bytes", uri: "/路径", args: map[string]string{"值": "中文🌱", "a": "x\ny"}, body: []byte("体\x00尾"), want: "/路径\n体\x00尾\nx\ny\n中文🌱"},
		{name: "empty argument", uri: "/", args: map[string]string{"a": ""}, want: "/\n\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := RequestInput(tt.uri, tt.args, tt.body)
			if got != tt.want {
				t.Fatalf("changed deployed byte format: got %q want %q", got, tt.want)
			}
			actual, err := features(context.Background(), got, 65536, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			expected, err := features(context.Background(), tt.want, 65536, time.Time{})
			if err != nil || !reflect.DeepEqual(actual, expected) {
				t.Fatalf("changed deployed model features: err=%v", err)
			}
		})
	}
}

func TestRequestInputKeepsFullPrefixAndModeCaps(t *testing.T) {
	for _, mode := range []string{"low", "standard", "high"} {
		t.Run(mode, func(t *testing.T) {
			profile, err := ProfileFor(mode)
			if err != nil {
				t.Fatal(err)
			}
			const prefix = "/路径\n"
			body := []byte(strings.Repeat("x", profile.MaxInputBytes-len(prefix)))
			input := RequestInput("/路径", nil, body)
			if len(input) != profile.MaxInputBytes || !strings.HasPrefix(input, prefix) || input != prefix+string(body) {
				t.Fatal("URI/body prefix was changed or truncated")
			}
			m := &Model{artifact: Artifact{Profile: profile, Weights: make([]float64, profile.Dimensions), Threshold: .5}}
			if _, err := m.Predict(context.Background(), input); err != nil {
				t.Fatalf("input at byte cap rejected: %v", err)
			}
			// A suffix after a cap-sized prefix must remain present and cause
			// rejection, rather than silently scoring only the accepted prefix.
			oversized := RequestInput("/路径", map[string]string{"suffix": "尾"}, body)
			if oversized != input+"\n尾" {
				t.Fatal("argument suffix was truncated")
			}
			if _, err := m.Predict(context.Background(), oversized); !errors.Is(err, ErrInputLimit) {
				t.Fatalf("oversized input was not rejected: %v", err)
			}
		})
	}
}
