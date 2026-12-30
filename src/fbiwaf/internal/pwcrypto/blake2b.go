package pwcrypto

import (
	"encoding/binary"
	"math/bits"
)

// Pure-Go RFC 7693 BLAKE2b implementation supporting arbitrary output sizes 1..64 bytes
// (required by RFC 9106 Argon2id H0 and H' variable-length hash).

var blake2bIV = [8]uint64{
	0x6a09e667f3bcc908, 0xbb67ae8584caa73b,
	0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
	0x510e527fade682d1, 0x9b05688c2b3e6c1f,
	0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

var blake2bSigma = [10][16]uint8{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
}

type blake2bState struct {
	h      [8]uint64
	t      [2]uint64
	buf    [128]byte
	buflen int
	outlen int
}

func newBlake2b(outlen int) *blake2bState {
	if outlen < 1 {
		outlen = 1
	}
	if outlen > 64 {
		outlen = 64
	}
	s := &blake2bState{
		h:      blake2bIV,
		outlen: outlen,
	}
	// Parameter block: fanout=1, depth=1, digest_length=outlen
	s.h[0] ^= 0x01010000 ^ uint64(outlen)
	return s
}

func (s *blake2bState) compress(block []byte, last bool) {
	var m [16]uint64
	for i := 0; i < 16; i++ {
		m[i] = binary.LittleEndian.Uint64(block[i*8 : i*8+8])
	}

	var v [16]uint64
	copy(v[0:8], s.h[:])
	copy(v[8:16], blake2bIV[:])
	v[12] ^= s.t[0]
	v[13] ^= s.t[1]
	if last {
		v[14] = ^v[14]
	}

	for r := 0; r < 12; r++ {
		sig := &blake2bSigma[r%10]
		g := func(a, b, c, d int, x, y uint64) {
			v[a] = v[a] + v[b] + x
			v[d] = bits.RotateLeft64(v[d]^v[a], -32)
			v[c] = v[c] + v[d]
			v[b] = bits.RotateLeft64(v[b]^v[c], -24)
			v[a] = v[a] + v[b] + y
			v[d] = bits.RotateLeft64(v[d]^v[a], -16)
			v[c] = v[c] + v[d]
			v[b] = bits.RotateLeft64(v[b]^v[c], -63)
		}
		g(0, 4, 8, 12, m[sig[0]], m[sig[1]])
		g(1, 5, 9, 13, m[sig[2]], m[sig[3]])
		g(2, 6, 10, 14, m[sig[4]], m[sig[5]])
		g(3, 7, 11, 15, m[sig[6]], m[sig[7]])
		g(0, 5, 10, 15, m[sig[8]], m[sig[9]])
		g(1, 6, 11, 12, m[sig[10]], m[sig[11]])
		g(2, 7, 8, 13, m[sig[12]], m[sig[13]])
		g(3, 4, 9, 14, m[sig[14]], m[sig[15]])
	}

	for i := 0; i < 8; i++ {
		s.h[i] ^= v[i] ^ v[i+8]
	}
}

func (s *blake2bState) addCounter(n uint64) {
	s.t[0] += n
	if s.t[0] < n {
		s.t[1]++
	}
}

func (s *blake2bState) write(p []byte) {
	if len(p) == 0 {
		return
	}
	// If buffer already holds data, top it up and compress only when more data remains
	if s.buflen > 0 {
		space := 128 - s.buflen
		if len(p) <= space {
			copy(s.buf[s.buflen:], p)
			s.buflen += len(p)
			return
		}
		copy(s.buf[s.buflen:], p[:space])
		s.addCounter(128)
		s.compress(s.buf[:], false)
		p = p[space:]
		s.buflen = 0
	}
	// Process full 128-byte blocks directly while keeping at least 1 byte for finalization
	for len(p) > 128 {
		s.addCounter(128)
		s.compress(p[:128], false)
		p = p[128:]
	}
	copy(s.buf[:], p)
	s.buflen = len(p)
}

func (s *blake2bState) sum(dst []byte) []byte {
	s.addCounter(uint64(s.buflen))
	for i := s.buflen; i < 128; i++ {
		s.buf[i] = 0
	}
	s.compress(s.buf[:], true)
	var out [64]byte
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint64(out[i*8:i*8+8], s.h[i])
	}
	res := append(dst, out[:s.outlen]...)
	// Wipe internal hash state
	for i := range s.h {
		s.h[i] = 0
	}
	for i := range s.buf {
		s.buf[i] = 0
	}
	for i := range out {
		out[i] = 0
	}
	return res
}

func blake2bSum(outlen int, chunks ...[]byte) []byte {
	st := newBlake2b(outlen)
	for _, c := range chunks {
		st.write(c)
	}
	return st.sum(nil)
}
