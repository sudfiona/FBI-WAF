package rules

import (
	"encoding/hex"
	"strconv"
	"strings"
	"testing"
)

func TestHexDecodeByteCompatibility(t *testing.T) {
	// Byte expectations follow the pinned upstream x2c unsigned arithmetic,
	// including pairs outside the hexadecimal alphabet. No validation is implied.
	for _, tc := range []struct{ name, input, want string }{
		{"empty", "", ""},
		{"odd only", "A", ""},
		{"mixed case", "414a4F", "AJO"},
		{"binary", "000180ff", "\x00\x01\x80\xff"},
		{"odd suffix", "4142f", "AB"},
		{"outside hex", "ggzz", "\x10S"},
		{"invalid high nibble", "G0", "\x00"},
		{"invalid low nibble", "0G", "\x10"},
		{"slash", "/0", "\xf0"},
		{"plus", "+1", "\xb1"},
		{"minus", "-1", "\xd1"},
		{"space", " 0", "\x00"},
		{"embedded nul", "\x000", "\x00"},
		{"high bytes", "\xff\x80\x80\xff", "\xc9\x38"},
		{"no SQL prefix recognition", "0x41", "!A"},
		{"single pass", "3431", "41"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Transform("hexdecode", tc.input); got != tc.want {
				t.Fatalf("hexDecode(%q)=%q want %q", tc.input, got, tc.want)
			}
		})
	}
	if got := ApplyTransforms([]string{"hexdecode", "hexdecode"}, "3431"); got != "A" {
		t.Fatalf("explicit second layer=%q", got)
	}
}

func TestHexDecodeBoundariesAndLegacy(t *testing.T) {
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	encoded := hex.EncodeToString(all)
	if got := Transform("hexdecode", encoded); got != string(all) {
		t.Fatal("valid whole-byte roundtrip failed")
	}
	for a := 0; a < 256; a++ {
		for b := 0; b < 256; b++ {
			pair := string([]byte{byte(a), byte(b)})
			got := Transform("hexdecode", pair)
			if len(got) != 1 {
				t.Fatalf("pair %x output width=%d", pair, len(got))
			}
			if odd := Transform("hexdecode", pair+"f"); odd != got {
				t.Fatalf("odd tail changed pair %x", pair)
			}
			wantLegacy := pair
			if value, err := strconv.ParseUint(pair, 16, 8); err == nil {
				wantLegacy = string([]byte{byte(value)})
			}
			if legacy := Transform("sqllhexdecode", pair+"f"); legacy != wantLegacy {
				t.Fatalf("legacy pair %x=%x want %x", pair, legacy, wantLegacy)
			}
		}
	}
	for _, tc := range []struct{ input, want string }{
		{strings.Repeat("zz", 100000) + "f", strings.Repeat("S", 100000)},
		{strings.Repeat("\x00\xff", 100000), strings.Repeat("\xa8", 100000)},
	} {
		if got := Transform("hexdecode", tc.input); got != tc.want {
			t.Fatalf("long mismatch: input=%d got=%d want=%d", len(tc.input), len(got), len(tc.want))
		}
	}
}
