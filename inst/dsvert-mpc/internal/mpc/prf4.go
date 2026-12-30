package mpc

import (
	"encoding/binary"
	"math/big"

	"github.com/cloudflare/circl/simd/keccakf1600"
	"github.com/markkurossi/mpc/ot"
)

// Four independent instances of the SAME SHAKE256 field PRF. CIRCL supplies
// only the 24-round permutation. The existing domain, SHAKE suffix, byte order
// and rejection stream are unchanged. Unsupported widths/CPUs use prf.
// Results are borrowed until the next call; callers consume/encode them first.
func (m *mascot) prf4(seeds [4]ot.Label, counter uint64) (out [4]*big.Int) {
	f := m.s.field
	for i := range out {
		out[i] = &m.prfValues[i]
	}
	if !keccakf1600.IsEnabledX4() || f.width > 136 {
		for i, seed := range seeds {
			out[i].Set(m.prf(seed, counter))
		}
		return
	}
	if m.prfFour == nil {
		m.prfFour = new(keccakf1600.StateX4)
	}
	state := m.prfFour.Initialize(false)
	clear(state)
	defer clear(state)
	const prefix = "dsVert MASCOT field PRF v1"
	var input [136]byte
	copy(input[:], prefix)
	input[len(prefix)+24] = 0x1f
	input[135] = 0x80
	for i, seed := range seeds {
		var label ot.LabelData
		copy(input[len(prefix):], seed.Bytes(&label))
		binary.BigEndian.PutUint64(input[len(prefix)+16:], counter)
		for j := 0; j < 17; j++ {
			state[4*j+i] = binary.LittleEndian.Uint64(input[8*j:])
		}
	}
	clear(input[:])
	m.prfFour.Permute()
	var buf [136]byte
	defer clear(buf[:])
	top := uint(f.prime.BitLen() % 8)
	if top == 0 {
		top = 8
	}
	for i := range seeds {
		for j := 0; j < (f.width+7)/8; j++ {
			binary.LittleEndian.PutUint64(buf[8*j:], state[4*j+i])
		}
		buf[0] &= byte((1 << top) - 1)
		out[i].SetBytes(buf[:f.width])
		if out[i].Cmp(f.prime) >= 0 {
			out[i].Set(m.prf(seeds[i], counter))
		}
	}
	return
}
