package rules

import "math/bits"

// ruleParity follows the pinned SecLang byte transform: parity counts all eight
// original bits, then only the high bit is set or cleared. In particular this
// is not a low-seven-bit parity encoder, nor generally idempotent on high bytes.
func ruleParity(v string, even bool) string {
	if v == "" {
		return v
	}
	out := []byte(v)
	for i, c := range out {
		odd := bits.OnesCount8(c)%2 != 0
		if odd == even {
			out[i] = c | 0x80
		} else {
			out[i] = c & 0x7f
		}
	}
	return string(out)
}
