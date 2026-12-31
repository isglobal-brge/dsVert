package mpc

import (
	"errors"
	"fmt"
	"math/big"
)

func pow2(k uint) *big.Int { return new(big.Int).Lsh(big.NewInt(1), k) }

// Affine adds a public encoded integer at the input's scale. Its public range
// is checked before evaluation, like Add and Scale.
func (s *Session) Affine(out string, a Share) (Share, error) {
	w, v, err := s.operation(out, "affine", a)
	if err != nil {
		return Share{}, err
	}
	c, _ := new(big.Int).SetString(w.Constant, 10)
	b, _ := new(big.Int).SetString(s.wires[a.name].Bound, 10)
	limit, _ := new(big.Int).SetString(w.Bound, 10)
	if w.Fraction != s.wires[a.name].Fraction || b.Add(b, new(big.Int).Abs(c)).Cmp(limit) > 0 {
		return Share{}, errors.New("MPC affine result exceeds its planned bound")
	}
	return s.store(out, s.plus(v[0], s.public(c))), nil
}

func (s *Session) integerWire(out, op string, a Share) (Wire, value, error) {
	w, v, err := s.operation(out, op, a)
	if err != nil {
		return Wire{}, value{}, err
	}
	k := w.IntegerBits
	b, _ := new(big.Int).SetString(s.wires[a.name].Bound, 10)
	// The public bound is symmetric; the signed interval is deliberately
	// strict at both ends. Include the offset and full statistical mask.
	maxOpen := new(big.Int).Add(pow2(k+s.plan.MaskBits), pow2(k))
	maxOpen.Sub(maxOpen, big.NewInt(2))
	if b.Cmp(pow2(k-1)) >= 0 || maxOpen.Cmp(s.field.prime) >= 0 {
		return Wire{}, value{}, errors.New("integer operation or mask exceeds field capacity")
	}
	return w, v[0], nil
}

// maskedInteger is PRandM plus the masked opening used by Catrina–Saxena
// TruncPr and Catrina–de Hoogh Mod2m/EQZ. This baseline uses authenticated
// arithmetic bits. It is not labelled or priced as an Escudero edaBit.
func (s *Session) maskedInteger(label string, a value, k, m uint) (*big.Int, value, []value, error) {
	if s.edaBackend() != nil {
		c, low, bits, err := s.maskedBinaryInteger(label, a, k, m)
		clear(bits)
		return c, low, nil, err
	}
	return s.maskedArithmeticInteger(label, a, k, m)
}
func (s *Session) maskedArithmeticInteger(label string, a value, k, m uint) (*big.Int, value, []value, error) {
	b, ok := s.online.backend.(BitBackend)
	if !ok {
		return nil, value{}, nil, s.fail(ErrPreprocessing)
	}
	id := "integer-mask/" + label
	if s.online.used[id] {
		return nil, value{}, nil, s.fail(ErrPreprocessing)
	}
	s.online.used[id] = true
	material, err := b.RandomBits(id, k+s.plan.MaskBits)
	if err != nil {
		return nil, value{}, nil, s.fail(err)
	}
	defer func() {
		for _, v := range material {
			v.clear()
		}
	}()
	if len(material) != int(k+s.plan.MaskBits) {
		return nil, value{}, nil, s.fail(ErrPreprocessing)
	}
	low, mask := s.public(new(big.Int)), s.public(new(big.Int))
	bits := make([]value, m)
	for i, v := range material {
		x, e := s.local(v)
		if e != nil {
			return nil, value{}, nil, s.fail(e)
		}
		term := s.times(x, pow2(uint(i)))
		mask = s.plus(mask, term)
		if uint(i) < m {
			bits[i] = x
			low = s.plus(low, term)
		}
	}
	c, err := s.open(label+"/masked", []value{s.plus(s.plus(a, mask), s.public(pow2(k-1)))})
	if err != nil {
		return nil, value{}, nil, err
	}
	return c[0], low, bits, nil
}

// TruncPr is FC 2010 TruncPr, with signed offset and exact modular division.
// Its decoded error is strictly less than one output ulp; integer products
// that need no rescaling never call this method.
func (s *Session) TruncPr(out string, a Share) (Share, error) {
	w, v, err := s.integerWire(out, "truncpr", a)
	if err != nil {
		return Share{}, err
	}
	m, k := w.Drop, w.IntegerBits
	in := s.wires[a.name]
	b, _ := new(big.Int).SetString(in.Bound, 10)
	limit, _ := new(big.Int).SetString(w.Bound, 10)
	if m == 0 || m >= k || m > in.Fraction || w.Fraction != in.Fraction-m ||
		new(big.Int).Rsh(new(big.Int).Add(b, new(big.Int).Sub(pow2(m), big.NewInt(1))), m).Cmp(limit) > 0 {
		return Share{}, errors.New("invalid truncation scale or bound")
	}
	c, low, _, err := s.maskedInteger(out, v, k, m)
	if err != nil {
		return Share{}, err
	}
	c.Mod(c, pow2(m))
	d := s.times(s.plus(s.minus(v, s.public(c)), low), new(big.Int).ModInverse(pow2(m), s.field.prime))
	return s.store(out, d), nil
}

// publicBitLT is SCN 2010 BitLTL (Protocol 4.1): carry-out of a+NOT(b)+1.
// Adjacent generate/propagate pairs are reduced as a balanced tree, with all
// independent products at each level opened in a single batch.
func (s *Session) publicBitLT(label string, a *big.Int, b []value) (value, error) {
	g, p := make([]value, len(b)), make([]value, len(b))
	one := s.public(big.NewInt(1))
	for i := range b {
		neg := s.minus(one, b[i])
		if a.Bit(i) == 0 {
			g[i] = s.public(new(big.Int))
			p[i] = neg
		} else {
			g[i] = neg
			p[i] = b[i]
		}
	}
	for level := 0; len(g) > 1; level++ {
		left, right := []value{}, []value{}
		for i := 0; i+1 < len(g); i += 2 {
			left = append(left, p[i+1], p[i+1])
			right = append(right, g[i], p[i])
		}
		products, err := s.products(fmt.Sprintf("%s/carry/%d", label, level), left, right)
		if err != nil {
			return value{}, err
		}
		gg, pp := []value{}, []value{}
		for i := 0; i+1 < len(g); i += 2 {
			gg = append(gg, s.plus(g[i+1], products[i]))
			pp = append(pp, products[i+1])
		}
		if len(g)%2 == 1 {
			gg = append(gg, g[len(g)-1])
			pp = append(pp, p[len(p)-1])
		}
		g, p = gg, pp
	}
	return s.minus(one, s.plus(g[0], p[0])), nil
}

func (s *Session) LTZ(out string, a Share) (Share, error) {
	w, v, err := s.integerWire(out, "ltz", a)
	if err != nil {
		return Share{}, err
	}
	if w.Fraction != 0 || w.Bound != "1" {
		return Share{}, errors.New("comparison requires a bit output")
	}
	result, err := s.ltzValue(out, v, w.IntegerBits)
	if err != nil {
		return Share{}, err
	}
	return s.store(out, result), nil
}

// The fixed family compiler also uses this same comparison on intermediate
// values whose signed bounds it has already established.
func (s *Session) ltzValue(out string, v value, k uint) (value, error) {
	m := k - 1
	if s.edaBackend() != nil {
		return s.binaryLTZ(out, v, k)
	}
	c, low, bits, err := s.maskedInteger(out, v, k, m)
	if err != nil {
		return value{}, err
	}
	c.Mod(c, pow2(m))
	u, err := s.publicBitLT(out, c, bits)
	if err != nil {
		return value{}, err
	}
	rem := s.plus(s.minus(s.public(c), low), s.times(u, pow2(m)))
	return s.times(s.minus(rem, v), new(big.Int).ModInverse(pow2(m), s.field.prime)), nil
}

func (s *Session) EQZ(out string, a Share) (Share, error) {
	w, v, err := s.integerWire(out, "eqz", a)
	if err != nil {
		return Share{}, err
	}
	if w.Fraction != 0 || w.Bound != "1" {
		return Share{}, errors.New("equality requires a bit output")
	}
	k := w.IntegerBits
	if s.edaBackend() != nil {
		r, e := s.binaryEQZ(out, v, k)
		if e != nil {
			return Share{}, e
		}
		return s.store(out, r), nil
	}
	c, _, bits, err := s.maskedInteger(out, v, k, k)
	if err != nil {
		return Share{}, err
	}
	// Remove the signed offset before comparing the low k bits with the mask.
	c.Sub(c, pow2(k-1)).Mod(c, pow2(k))
	terms := make([]value, k)
	for i := range terms {
		terms[i] = bits[i]
		if c.Bit(i) == 0 {
			terms[i] = s.minus(s.public(big.NewInt(1)), bits[i])
		}
	}
	for level := 0; len(terms) > 1; level++ {
		left, right := []value{}, []value{}
		for i := 0; i+1 < len(terms); i += 2 {
			left = append(left, terms[i])
			right = append(right, terms[i+1])
		}
		p, e := s.products(fmt.Sprintf("%s/equal/%d", out, level), left, right)
		if e != nil {
			return Share{}, e
		}
		if len(terms)%2 == 1 {
			p = append(p, terms[len(terms)-1])
		}
		terms = p
	}
	return s.store(out, terms[0]), nil
}
