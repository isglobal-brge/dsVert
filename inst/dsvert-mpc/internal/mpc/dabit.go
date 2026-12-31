package mpc

import (
	"errors"
	"fmt"
	"io"
	"math/big"
	"math/bits"
)

type daBit struct {
	a value
	b binaryValue
}

// A conversion refill amortizes the complete published daBit checks over
// 1,024 outputs. Larger known demands are generated in one call. The pool is
// session-local, consumed once and cleared by Close; this policy needs no C++.
const daBitBatch = 1024

func (m *mascot) takeDaBits(id string, count int) ([]daBit, error) {
	if count < 1 {
		return nil, ErrPreprocessing
	}
	if len(m.daPool) < count {
		v, err := m.checkedDaBits(id, max(daBitBatch, count-len(m.daPool)))
		if err != nil {
			return nil, err
		}
		m.daPool = append(m.daPool, v...)
		clear(v)
	}
	out := append([]daBit(nil), m.daPool[:count]...)
	clear(m.daPool[:count])
	m.daPool = m.daPool[count:]
	return out, nil
}

func (m *mascot) authenticateTiles(source string, inputs []*big.Int, n int) ([]value, error) {
	s := m.s
	tile := int(max(uint64(1), s.plan.MemoryBytes/(uint64(s.field.prime.BitLen())*uint64(512+64*len(s.plan.Owners))*4)))
	out := make([]value, n)
	for first := 0; first < n; {
		size := min(tile, n-first)
		var local []*big.Int
		if source == s.owner {
			local = inputs[first : first+size]
		}
		v, err := m.authenticate(source, local, size)
		if err != nil {
			return nil, err
		}
		copy(out[first:], v)
		first += size
	}
	return out, nil
}

func clearValues(v []value) {
	for _, x := range v {
		wipe(x.x)
		wipe(x.mac)
	}
	clear(v)
}
func clearDaBits(v []daBit) {
	for _, x := range v {
		wipe(x.a.x)
		wipe(x.a.mac)
	}
	clear(v)
}

// checkedDaBits implements Escudero et al., Appendix A, Figures 13 and 16.
// All owners contribute. The last s candidates are discarded. Integer masking
// uses the declared 64-bit margin above the largest possible subset sum.
func (m *mascot) checkedDaBits(id string, count int) ([]daBit, error) {
	if count < 1 {
		return nil, ErrPreprocessing
	}
	s := m.s
	checks := int(s.plan.CheckBits)
	total := count + checks
	maskWidth := int(s.plan.MaskBits) + bits.Len(uint(total))
	maxOpen := new(big.Int).Add(pow2(uint(maskWidth+1)), big.NewInt(int64(total)))
	if maxOpen.Cmp(s.field.prime) >= 0 {
		return nil, errors.New("daBit integer checks require a larger field")
	}
	if uint64(total+checks*maskWidth)*1024 > s.plan.MemoryBytes/4 {
		return nil, errors.New("daBit queue exceeds its working budget")
	}
	masks := make([]LocalMaterial, 0, checks*maskWidth)
	defer func() {
		for _, x := range masks {
			x.clear()
		}
	}()
	for first := 0; first < checks*maskWidth; {
		n := min(checks*maskWidth-first, s.field.prime.BitLen())
		v, err := m.RandomBits(fmt.Sprintf("dabit/%s/mask/%d", id, first), uint(n))
		if err != nil {
			return nil, err
		}
		masks = append(masks, v...)
		first += n
	}
	ids := make([]string, (len(s.plan.Owners)-1)*total+count)
	for i := range ids {
		ids[i] = fmt.Sprintf("dabit/%s/product/%d", id, i)
	}
	if err := m.PreprocessTriples(ids); err != nil {
		return nil, err
	}
	if err := m.begin("dabit/"+id, 1); err != nil {
		return nil, err
	}
	binary, err := m.binaryBackend()
	if err != nil {
		return nil, err
	}
	own, err := randomBinary(total)
	if err != nil {
		return nil, err
	}
	defer clear(own)
	binaryShares, err := binary.authenticate(own)
	if err != nil {
		return nil, err
	}
	var a []value
	next := 0
	multiply := func(left, right []value) ([]value, error) {
		material := make([][3]LocalMaterial, len(left))
		for i := range material {
			var e error
			material[i], e = m.Triple(ids[next])
			if e != nil {
				return nil, e
			}
			next++
		}
		return s.beaver(fmt.Sprintf("dabit-products/%d", next), left, right, material)
	}
	for _, owner := range s.plan.Owners {
		var input []*big.Int
		if owner == s.owner {
			input = make([]*big.Int, total)
			for i, v := range own {
				input[i] = big.NewInt(int64(v))
			}
		}
		part, e := m.authenticateTiles(owner, input, total)
		for _, v := range input {
			wipe(v)
		}
		if e != nil {
			return nil, e
		}
		if a == nil {
			a = part
			continue
		}
		product, e := multiply(a, part)
		if e != nil {
			return nil, e
		}
		merged := make([]value, total)
		for i := range merged {
			merged[i] = s.minus(s.plus(a[i], part[i]), s.times(product[i], big.NewInt(2)))
		}
		clearValues(a)
		clearValues(part)
		clearValues(product)
		a = merged
	}
	defer clearValues(a)
	coins, err := binary.coins("dabit-check-coefficients")
	if err != nil {
		return nil, err
	}
	av := make([]value, checks)
	bv := make([]binaryValue, checks)
	for j := 0; j < checks; j++ {
		av[j] = s.public(new(big.Int))
		bv[j] = binary.public(0)
		// MP-SPDZ DabitSacrifice uses one distinct discarded candidate per
		// check, in addition to the random subset of retained candidates.
		av[j] = s.plus(av[j], a[count+j])
		bv[j] = binaryXOR(bv[j], binaryShares[count+j])
		coeff := make([]byte, count)
		if _, err = io.ReadFull(coins, coeff); err != nil {
			return nil, err
		}
		for i, r := range coeff {
			if r&1 != 0 {
				av[j] = s.plus(av[j], a[i])
				bv[j] = binaryXOR(bv[j], binaryShares[i])
			}
		}
		for i := 0; i < maskWidth; i++ {
			v, e := s.local(masks[j*maskWidth+i])
			if e != nil {
				return nil, e
			}
			av[j] = s.plus(av[j], s.times(v, pow2(uint(i+1))))
		}
	}
	ac, err := s.open("dabit-parities", av)
	clearValues(av)
	if err != nil {
		return nil, err
	}
	bc, err := binary.open(bv)
	clear(bv)
	if err != nil {
		return nil, err
	}
	for i, v := range ac {
		if byte(v.Bit(0)) != bc[i] {
			return nil, s.fail(errors.New("daBit consistency check failed"))
		}
	}
	clear(bc)
	neg := make([]value, count)
	for i := range neg {
		neg[i] = s.minus(s.public(big.NewInt(1)), a[i])
	}
	product, err := multiply(a[:count], neg)
	clearValues(neg)
	if err != nil {
		return nil, err
	}
	zero, err := s.open("dabit-bitness", product)
	clearValues(product)
	if err != nil {
		return nil, err
	}
	for _, v := range zero {
		if v.Sign() != 0 {
			return nil, s.fail(errors.New("daBit bitness check failed"))
		}
	}
	if err = m.end(); err != nil {
		return nil, err
	}
	out := make([]daBit, count)
	for i := range out {
		out[i] = daBit{value{new(big.Int).Set(a[i].x), new(big.Int).Set(a[i].mac)}, binaryShares[i]}
	}
	clear(binaryShares)
	return out, nil
}

// ConvertB2A consumes one checked daBit for each converted bit. Only b XOR r
// is opened in the binary domain; the arithmetic output is r or 1-r.
func (t *tiny) toArithmetic(b []binaryValue, masks []daBit) ([]value, error) {
	if len(b) == 0 || len(b) != len(masks) {
		return nil, ErrPreprocessing
	}
	hidden := make([]binaryValue, len(b))
	for i := range hidden {
		hidden[i] = binaryXOR(b[i], masks[i].b)
	}
	opened, err := t.open(hidden)
	clear(hidden)
	if err != nil {
		return nil, err
	}
	out := make([]value, len(b))
	s := t.m.s
	for i, x := range opened {
		if x == 0 {
			out[i] = value{new(big.Int).Set(masks[i].a.x), new(big.Int).Set(masks[i].a.mac)}
		} else {
			out[i] = s.minus(s.public(big.NewInt(1)), masks[i].a)
		}
	}
	clear(opened)
	clearDaBits(masks)
	return out, nil
}
