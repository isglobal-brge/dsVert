package mpc

import (
	"fmt"
	"math/big"
)

func (s *Session) edaBackend() *mascot {
	b := s.online.backend
	if wrapper, ok := b.(interface{ Unwrap() Backend }); ok {
		b = wrapper.Unwrap()
	}
	m, ok := b.(*mascot)
	if ok && m.eda {
		return m
	}
	return nil
}
func (s *Session) maskedBinaryInteger(label string, a value, k, m uint) (*big.Int, value, []binaryValue, error) {
	backend := s.edaBackend()
	id := "integer-mask/" + label
	if backend == nil || s.online.used[id] {
		return nil, value{}, nil, s.fail(ErrPreprocessing)
	}
	s.online.used[id] = true
	mask, low, bits, err := backend.integerEdaMask(k, m)
	if err != nil {
		return nil, value{}, nil, s.fail(err)
	}
	c, err := s.open(label+"/masked", []value{s.plus(s.plus(a, mask), s.public(pow2(k-1)))})
	clearValues([]value{mask})
	if err != nil {
		return nil, value{}, nil, err
	}
	return c[0], low, bits, nil
}
func (m *mascot) binaryCompare(label string, c *big.Int, b []binaryValue, equal bool) (value, error) {
	if len(m.daPool) == 0 {
		v, err := m.checkedDaBits(label+"/conversion", edaCount)
		if err != nil {
			return value{}, err
		}
		m.daPool = v
	}
	mask := m.daPool[:1]
	m.daPool = m.daPool[1:]
	defer clearDaBits(mask)
	if err := m.begin("binary-comparison/"+label, 1); err != nil {
		return value{}, err
	}
	t, err := m.binaryBackend()
	if err != nil {
		return value{}, err
	}
	var result binaryValue
	if equal {
		terms := make([]binaryValue, len(b))
		for i, v := range b {
			terms[i] = v
			if c.Bit(i) == 0 {
				terms[i] = binaryXOR(v, t.public(1))
			}
		}
		for len(terms) > 1 {
			a, d := make([]binaryValue, len(terms)/2), make([]binaryValue, len(terms)/2)
			for i := range a {
				a[i] = terms[2*i]
				d[i] = terms[2*i+1]
			}
			p, e := t.and(a, d)
			clear(a)
			clear(d)
			if e != nil {
				return value{}, e
			}
			if len(terms)%2 == 1 {
				p = append(p, terms[len(terms)-1])
			}
			clear(terms)
			terms = p
		}
		result = terms[0]
		clear(terms)
	} else {
		g, p := make([]binaryValue, len(b)), make([]binaryValue, len(b))
		for i, v := range b {
			neg := binaryXOR(t.public(1), v)
			if c.Bit(i) == 0 {
				g[i] = t.public(0)
				p[i] = neg
			} else {
				g[i] = neg
				p[i] = v
			}
		}
		for len(g) > 1 {
			a, d := make([]binaryValue, 0, 2*(len(g)/2)), make([]binaryValue, 0, 2*(len(g)/2))
			for i := 0; i+1 < len(g); i += 2 {
				a = append(a, p[i+1], p[i+1])
				d = append(d, g[i], p[i])
			}
			products, e := t.and(a, d)
			clear(a)
			clear(d)
			if e != nil {
				return value{}, e
			}
			gg, pp := []binaryValue{}, []binaryValue{}
			for i := 0; i+1 < len(g); i += 2 {
				gg = append(gg, binaryXOR(g[i+1], products[i]))
				pp = append(pp, products[i+1])
			}
			if len(g)%2 == 1 {
				gg = append(gg, g[len(g)-1])
				pp = append(pp, p[len(p)-1])
			}
			clear(g)
			clear(p)
			clear(products)
			g, p = gg, pp
		}
		result = binaryXOR(t.public(1), binaryXOR(g[0], p[0]))
		clear(g)
		clear(p)
	}
	converted, err := t.toArithmetic([]binaryValue{result}, mask)
	if err != nil {
		return value{}, err
	}
	if err = m.end(); err != nil {
		return value{}, err
	}
	return converted[0], nil
}

func (s *Session) binaryLTZ(out string, v value, k uint) (value, error) {
	m := k - 1
	c, low, bits, err := s.maskedBinaryInteger(out, v, k, m)
	if err != nil {
		return value{}, err
	}
	defer clear(bits)
	defer clearValues([]value{low})
	c.Mod(c, pow2(m))
	u, err := s.edaBackend().binaryCompare(fmt.Sprintf("%s/%s", s.online.batch, out), c, bits, false)
	if err != nil {
		return value{}, s.fail(err)
	}
	rem := s.plus(s.minus(s.public(c), low), s.times(u, pow2(m)))
	return s.times(s.minus(rem, v), new(big.Int).ModInverse(pow2(m), s.field.prime)), nil
}
func (s *Session) binaryEQZ(out string, v value, k uint) (value, error) {
	c, low, bits, err := s.maskedBinaryInteger(out, v, k, k)
	if err != nil {
		return value{}, err
	}
	defer clear(bits)
	defer clearValues([]value{low})
	c.Sub(c, pow2(k-1)).Mod(c, pow2(k))
	r, err := s.edaBackend().binaryCompare(fmt.Sprintf("%s/%s", s.online.batch, out), c, bits, true)
	if err != nil {
		return value{}, s.fail(err)
	}
	return r, nil
}
