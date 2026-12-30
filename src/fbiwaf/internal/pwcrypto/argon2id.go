package pwcrypto

import (
	"encoding/binary"
	"math/bits"
	"sync"
)

// Pure-Go RFC 9106 Argon2id (version 0x13) implementation.
// Combines Argon2i (side-channel resistant) on pass 0 slices 0..1 with
// Argon2d (GPU/ASIC memory-hard) on all remaining slices.

const (
	argon2Version    uint32 = 0x13
	argon2TypeID     uint32 = 2
	argon2SyncPoints uint32 = 4
)

type argon2Block [128]uint64

// Argon2idKey derives a key of length keyLen bytes using RFC 9106 Argon2id.
// secret and ad are optional (nil for standard password hashing).
func Argon2idKey(password, salt, secret, ad []byte, timeCost, memoryKiB uint32, threads uint8, keyLen uint32) []byte {
	if timeCost < 1 {
		timeCost = 1
	}
	if threads < 1 {
		threads = 1
	}
	lanes := uint32(threads)
	if memoryKiB < 8*lanes {
		memoryKiB = 8 * lanes
	}
	// Number of 1024-byte blocks rounded down to multiple of 4*lanes
	blocks := memoryKiB
	segmentLen := blocks / (lanes * argon2SyncPoints)
	laneLen := segmentLen * argon2SyncPoints
	totalBlocks := laneLen * lanes

	// Compute H0 (64 bytes) per RFC 9106 §3.2
	h0 := argon2H0(lanes, keyLen, memoryKiB, timeCost, argon2Version, argon2TypeID, password, salt, secret, ad)
	defer wipeBytes(h0)

	mem := make([]argon2Block, totalBlocks)
	defer wipeBlocks(mem)

	// Initialize first two blocks of each lane: B[i][0] = H'(H0 || 0 || i), B[i][1] = H'(H0 || 1 || i)
	var b0Input [72]byte
	copy(b0Input[:64], h0)
	defer wipeBytes(b0Input[:])
	for lane := uint32(0); lane < lanes; lane++ {
		binary.LittleEndian.PutUint32(b0Input[64:68], 0)
		binary.LittleEndian.PutUint32(b0Input[68:72], lane)
		argon2Hash1024(&mem[lane*laneLen+0], b0Input[:])

		binary.LittleEndian.PutUint32(b0Input[64:68], 1)
		argon2Hash1024(&mem[lane*laneLen+1], b0Input[:])
	}

	// Process passes & slices
	for pass := uint32(0); pass < timeCost; pass++ {
		for slice := uint32(0); slice < argon2SyncPoints; slice++ {
			if lanes == 1 {
				fillSegment(mem, pass, 0, slice, timeCost, laneLen, segmentLen, lanes)
			} else {
				var wg sync.WaitGroup
				wg.Add(int(lanes))
				for lane := uint32(0); lane < lanes; lane++ {
					l := lane
					go func() {
						defer wg.Done()
						fillSegment(mem, pass, l, slice, timeCost, laneLen, segmentLen, lanes)
					}()
				}
				wg.Wait()
			}
		}
	}

	// Final block C = B[0][q-1] XOR B[1][q-1] XOR ... XOR B[p-1][q-1]
	var finalBlock argon2Block
	for lane := uint32(0); lane < lanes; lane++ {
		last := &mem[lane*laneLen+laneLen-1]
		for i := 0; i < 128; i++ {
			finalBlock[i] ^= last[i]
		}
	}
	var finalBytes [1024]byte
	for i := 0; i < 128; i++ {
		binary.LittleEndian.PutUint64(finalBytes[i*8:i*8+8], finalBlock[i])
	}
	defer wipeBytes(finalBytes[:])
	for i := range finalBlock {
		finalBlock[i] = 0
	}

	return argon2HPrime(finalBytes[:], keyLen)
}

func argon2H0(lanes, tagLen, memoryKiB, timeCost, version, typ uint32, password, salt, secret, ad []byte) []byte {
	st := newBlake2b(64)
	var le [4]byte
	writeU32 := func(v uint32) {
		binary.LittleEndian.PutUint32(le[:], v)
		st.write(le[:])
	}
	writeBytes := func(b []byte) {
		writeU32(uint32(len(b)))
		if len(b) > 0 {
			st.write(b)
		}
	}
	writeU32(lanes)
	writeU32(tagLen)
	writeU32(memoryKiB)
	writeU32(timeCost)
	writeU32(version)
	writeU32(typ)
	writeBytes(password)
	writeBytes(salt)
	writeBytes(secret)
	writeBytes(ad)
	return st.sum(nil)
}

// argon2HPrime implements the variable-length BLAKE2b hash H'(X, T) per RFC 9106 §3.3.
func argon2HPrime(in []byte, outLen uint32) []byte {
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], outLen)

	if outLen <= 64 {
		return blake2bSum(int(outLen), lenBuf[:], in)
	}

	out := make([]byte, outLen)
	v := blake2bSum(64, lenBuf[:], in)
	copy(out[:32], v[:32])
	offset := uint32(32)

	for outLen-offset > 64 {
		v = blake2bSum(64, v)
		copy(out[offset:offset+32], v[:32])
		offset += 32
	}
	rem := int(outLen - offset)
	last := blake2bSum(rem, v)
	copy(out[offset:], last)
	wipeBytes(v)
	wipeBytes(last)
	return out
}

func argon2Hash1024(dst *argon2Block, in []byte) {
	b := argon2HPrime(in, 1024)
	for i := 0; i < 128; i++ {
		dst[i] = binary.LittleEndian.Uint64(b[i*8 : i*8+8])
	}
	wipeBytes(b)
}

func fillSegment(mem []argon2Block, pass, lane, slice, timeCost, laneLen, segmentLen, lanes uint32) {
	dataIndependent := pass == 0 && slice < 2

	var zeroBlock, inputBlock, addrBlock argon2Block
	if dataIndependent {
		inputBlock[0] = uint64(pass)
		inputBlock[1] = uint64(lane)
		inputBlock[2] = uint64(slice)
		inputBlock[3] = uint64(laneLen * lanes)
		inputBlock[4] = uint64(timeCost)
		inputBlock[5] = uint64(argon2TypeID)
	}

	startIndex := uint32(0)
	if pass == 0 && slice == 0 {
		startIndex = 2
		if dataIndependent {
			inputBlock[6]++
			compressBlock(&addrBlock, &zeroBlock, &inputBlock, false)
			compressBlock(&addrBlock, &zeroBlock, &addrBlock, false)
		}
	}

	currOffset := lane*laneLen + slice*segmentLen + startIndex
	var prevOffset uint32
	if currOffset%laneLen == 0 {
		prevOffset = currOffset + laneLen - 1
	} else {
		prevOffset = currOffset - 1
	}

	for i := startIndex; i < segmentLen; i++ {
		if currOffset%laneLen == 1 {
			prevOffset = currOffset - 1
		}

		var pseudoRand uint64
		if dataIndependent {
			if i%128 == 0 {
				inputBlock[6]++
				compressBlock(&addrBlock, &zeroBlock, &inputBlock, false)
				compressBlock(&addrBlock, &zeroBlock, &addrBlock, false)
			}
			pseudoRand = addrBlock[i%128]
		} else {
			pseudoRand = mem[prevOffset][0]
		}

		refLane := uint32(pseudoRand>>32) % lanes
		if pass == 0 && slice == 0 {
			refLane = lane
		}

		refIndex := indexAlpha(pass, slice, i, laneLen, segmentLen, refLane == lane, uint32(pseudoRand))
		refBlock := &mem[refLane*laneLen+refIndex]
		prevBlock := &mem[prevOffset]
		currBlock := &mem[currOffset]

		compressBlock(currBlock, prevBlock, refBlock, pass != 0)

		currOffset++
		prevOffset++
		if prevOffset >= (lane+1)*laneLen {
			prevOffset = lane * laneLen
		}
	}
}

func indexAlpha(pass, slice, index, laneLen, segmentLen uint32, sameLane bool, pseudoRand uint32) uint32 {
	var refAreaSize uint32
	if pass == 0 {
		if slice == 0 {
			refAreaSize = index - 1
		} else if sameLane {
			refAreaSize = slice*segmentLen + index - 1
		} else {
			refAreaSize = slice * segmentLen
			if index == 0 {
				refAreaSize--
			}
		}
	} else {
		if sameLane {
			refAreaSize = laneLen - segmentLen + index - 1
		} else {
			refAreaSize = laneLen - segmentLen
			if index == 0 {
				refAreaSize--
			}
		}
	}

	relPos := uint64(pseudoRand)
	relPos = (relPos * relPos) >> 32
	relPos = uint64(refAreaSize) - 1 - ((uint64(refAreaSize) * relPos) >> 32)

	var startPos uint32
	if pass != 0 && slice != argon2SyncPoints-1 {
		startPos = (slice + 1) * segmentLen
	}
	return (startPos + uint32(relPos)) % laneLen
}

func blamkaG(v *argon2Block, a, b, c, d int) {
	va, vb, vc, vd := v[a], v[b], v[c], v[d]

	va = va + vb + 2*uint64(uint32(va))*uint64(uint32(vb))
	vd = bits.RotateLeft64(vd^va, -32)
	vc = vc + vd + 2*uint64(uint32(vc))*uint64(uint32(vd))
	vb = bits.RotateLeft64(vb^vc, -24)

	va = va + vb + 2*uint64(uint32(va))*uint64(uint32(vb))
	vd = bits.RotateLeft64(vd^va, -16)
	vc = vc + vd + 2*uint64(uint32(vc))*uint64(uint32(vd))
	vb = bits.RotateLeft64(vb^vc, -63)

	v[a], v[b], v[c], v[d] = va, vb, vc, vd
}

func blamkaP(v *argon2Block, i0, i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13, i14, i15 int) {
	blamkaG(v, i0, i4, i8, i12)
	blamkaG(v, i1, i5, i9, i13)
	blamkaG(v, i2, i6, i10, i14)
	blamkaG(v, i3, i7, i11, i15)

	blamkaG(v, i0, i5, i10, i15)
	blamkaG(v, i1, i6, i11, i12)
	blamkaG(v, i2, i7, i8, i13)
	blamkaG(v, i3, i4, i9, i14)
}

func compressBlock(dst, x, y *argon2Block, xorWithDst bool) {
	var r, z argon2Block
	for i := 0; i < 128; i++ {
		r[i] = x[i] ^ y[i]
		z[i] = r[i]
	}

	// Row-wise permutation P on 8 rows of 16 uint64s
	for row := 0; row < 8; row++ {
		o := row * 16
		blamkaP(&z,
			o+0, o+1, o+2, o+3, o+4, o+5, o+6, o+7,
			o+8, o+9, o+10, o+11, o+12, o+13, o+14, o+15)
	}

	// Column-wise permutation P on 8 pairs of columns
	for col := 0; col < 8; col++ {
		c := col * 2
		blamkaP(&z,
			c+0, c+1, c+16, c+17, c+32, c+33, c+48, c+49,
			c+64, c+65, c+80, c+81, c+96, c+97, c+112, c+113)
	}

	if xorWithDst {
		for i := 0; i < 128; i++ {
			dst[i] ^= r[i] ^ z[i]
		}
	} else {
		for i := 0; i < 128; i++ {
			dst[i] = r[i] ^ z[i]
		}
	}
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func wipeBlocks(blocks []argon2Block) {
	for i := range blocks {
		for j := range blocks[i] {
			blocks[i][j] = 0
		}
	}
}
