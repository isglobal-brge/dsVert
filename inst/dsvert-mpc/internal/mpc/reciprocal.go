package mpc

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

type numericRange struct {
	low, high, error *big.Rat
	denominator      string
}

func rat2(power int) *big.Rat {
	if power < 0 {
		return new(big.Rat).SetFrac(big.NewInt(1), pow2(uint(-power)))
	}
	return new(big.Rat).SetInt(pow2(uint(power)))
}
func (s *Session) positiveInput(a Share) (*big.Rat, *big.Rat, error) {
	w := s.wires[a.name]
	lo, ok := new(big.Int).SetString(w.Minimum, 10)
	hi, ok2 := new(big.Int).SetString(w.Bound, 10)
	// This initial implementation accepts declared owner-local positive inputs.
	// A future condensed-entry builder must establish its own interval first.
	if w.Op != "input" || !ok || !ok2 || lo.Sign() <= 0 || lo.Cmp(hi) > 0 {
		return nil, nil, errors.New("reciprocal requires a declared positive input band")
	}
	return new(big.Rat).SetFrac(lo, pow2(w.Fraction)), new(big.Rat).SetFrac(hi, pow2(w.Fraction)), nil
}
func (s *Session) cut(label string, a value, k, m uint) (value, error) {
	if m == 0 {
		return a, nil
	}
	if m >= k || new(big.Int).Add(pow2(k+s.plan.MaskBits), pow2(k)).Cmp(s.field.prime) >= 0 {
		return value{}, errors.New("reciprocal truncation exceeds field capacity")
	}
	c, low, _, err := s.maskedInteger(label, a, k, m)
	if err != nil {
		return value{}, err
	}
	c.Mod(c, pow2(m))
	return s.times(s.plus(s.minus(a, s.public(c)), low), new(big.Int).ModInverse(pow2(m), s.field.prime)), nil
}
func (s *Session) reciprocalOutput(w Wire, v value, lo, hi, errBound *big.Rat) (Share, error) {
	claimed, ok := new(big.Rat).SetString(w.ErrorBound)
	if !ok || claimed.Sign() <= 0 || errBound.Cmp(claimed) > 0 {
		return Share{}, errors.New("reciprocal error exceeds its planned certificate")
	}
	lower := new(big.Rat).Sub(new(big.Rat).Inv(hi), errBound)
	upper := new(big.Rat).Add(new(big.Rat).Inv(lo), errBound)
	bound, _ := new(big.Int).SetString(w.Bound, 10)
	if new(big.Rat).Mul(upper, rat2(int(w.Fraction))).Cmp(new(big.Rat).SetInt(bound)) > 0 {
		return Share{}, errors.New("reciprocal exceeds its planned output bound")
	}
	if s.numeric == nil {
		s.numeric = map[string]numericRange{}
	}
	s.numeric[w.Name] = numericRange{lower, upper, new(big.Rat).Set(errBound), w.Inputs[0]}
	return s.store(w.Name, v), nil
}

// goldschmidtGraph is also used by field sizing and the exp/log compiler.
// A single emitted FC 2010 schedule serves public and secret normalization.
func goldschmidtGraph(input Wire, w Wire) (*numericGraph, error) {
	if input.Op != "input" || w.Fraction == 0 || w.Fraction != input.Fraction || w.Steps == 0 {
		return nil, errors.New("invalid reciprocal scale")
	}
	lo, ok := new(big.Int).SetString(input.Minimum, 10)
	hi, good := new(big.Int).SetString(input.Bound, 10)
	if !ok || !good || lo.Sign() <= 0 || lo.Cmp(hi) > 0 {
		return nil, errors.New("missing positive denominator range")
	}
	g := &numericGraph{fraction: w.Fraction}
	lower := new(big.Rat).Mul(new(big.Rat).SetInt(lo), fixed.ULP(w.Fraction))
	upper := new(big.Rat).Mul(new(big.Rat).SetInt(hi), fixed.ULP(w.Fraction))
	if upper.Cmp(rat2(w.Power)) > 0 {
		return nil, errors.New("public reciprocal normalization does not cover its band")
	}
	inputNode := g.node(numericNode{op: "input", bound: exactBound(lower, upper, w.Fraction)})
	g.output = g.inverseAtPower(inputNode, w.Steps, w.Power)
	if g.err != nil {
		return nil, g.err
	}
	return g, nil
}

// Goldschmidt executes the same bounded graph used for internal denominators.
func (s *Session) Goldschmidt(out string, d Share) (Share, error) {
	w, v, err := s.operation(out, "goldschmidt", d)
	if err != nil {
		return Share{}, err
	}
	if w.Power > s.field.prime.BitLen() || w.Power < -s.field.prime.BitLen() {
		return Share{}, errors.New("invalid reciprocal scale")
	}
	lo, hi, err := s.positiveInput(d)
	if err != nil {
		return Share{}, err
	}
	graph, err := goldschmidtGraph(s.wires[d.name], w)
	if err != nil {
		return Share{}, err
	}
	if err = graph.fits(s.plan); err != nil {
		return Share{}, err
	}
	bound := graph.bound(graph.output).Error()
	claimed, ok := new(big.Rat).SetString(w.ErrorBound)
	if !ok || bound.Cmp(claimed) > 0 {
		return Share{}, errors.New("increase reciprocal precision or steps before this pass")
	}
	y, err := graph.evaluate(s, out, v[0])
	if err != nil {
		return Share{}, err
	}
	return s.reciprocalOutput(w, y, lo, hi, bound)
}

// Newton keeps the seed inside this session. Its initial residual is derived
// from the public input band and the seed's previous certificate. Public
// damping brings the maximum d*y below two; iterations are fixed in the plan.
func (s *Session) Newton(out string, d, seed Share) (Share, error) {
	w, v, err := s.operation(out, "newton", d, seed)
	if err != nil {
		return Share{}, err
	}
	lo, hi, err := s.positiveInput(d)
	if err != nil {
		return Share{}, err
	}
	previous, ok := s.numeric[seed.name]
	f := w.Fraction
	if !ok || previous.low.Sign() <= 0 || f == 0 || w.Steps == 0 || s.wires[d.name].Fraction != f || s.wires[seed.name].Fraction != f {
		return Share{}, errors.New("Newton requires a certified live-session seed")
	}
	damping, r, err := fixed.NewtonSeed(f, lo, hi, previous.low, previous.high)
	if w.ChangeBound != "" {
		// Family builders establish this bound from their public damped step.
		// If d/d_old lies in [1/c,c], |1-d*y_old| <= c-1+d*error_old.
		change, valid := new(big.Rat).SetString(w.ChangeBound)
		if !valid || change.Cmp(fixed.R(1, 1)) < 0 || previous.denominator == "" {
			return Share{}, errors.New("invalid live denominator change bound")
		}
		damping = 0
		r = new(big.Rat).Add(new(big.Rat).Sub(change, fixed.R(1, 1)), new(big.Rat).Mul(hi, previous.error))
		err = nil
	}
	if previous.denominator == d.name {
		// The same live denominator is the zero-change band, so retain the
		// previous error relation instead of discarding it into a box bound.
		damping = 0
		r = new(big.Rat).Mul(hi, previous.error)
		err = nil
	}
	if err != nil {
		return Share{}, err
	}
	profile, err := fixed.Newton(f, w.Steps, lo, hi, r)
	if err != nil {
		return Share{}, err
	}
	claimed, valid := new(big.Rat).SetString(w.ErrorBound)
	if !valid || profile.Error.Cmp(claimed) > 0 {
		return Share{}, errors.New("increase warm reciprocal precision or steps before this pass")
	}
	// |1-d*y|<1 throughout the certified schedule. Charge the exact product
	// range before truncation, rather than a blanket 4*f integer width.
	dyBits := 2*f + 3
	yMagnitude := new(big.Rat).Mul(profile.MaxY, fixed.R(3, 1))
	yRange, _ := fixed.New(new(big.Rat), yMagnitude, new(big.Rat), 2*f)
	yBits := uint(yRange.IntegerBound().BitLen() + 1)
	for _, k := range []uint{dyBits, yBits} {
		if new(big.Int).Add(pow2(k+s.plan.MaskBits), pow2(k)).Cmp(s.field.prime) >= 0 {
			return Share{}, errors.New("Newton intermediates require a larger field")
		}
	}
	y := v[1]
	if damping > 0 {
		seedBound, _ := new(big.Int).SetString(s.wires[seed.name].Bound, 10)
		y, err = s.cut(out+"/damp", y, uint(seedBound.BitLen()+1), damping)
		if err != nil {
			return Share{}, err
		}
	}
	for i := uint(0); i < w.Steps; i++ {
		label := fmt.Sprintf("%s/step/%d", out, i)
		p, e := s.products(label+"/dy", []value{v[0]}, []value{y})
		if e != nil {
			return Share{}, e
		}
		dy, e := s.cut(label+"/dy", p[0], dyBits, f)
		if e != nil {
			return Share{}, e
		}
		p, e = s.products(label+"/y", []value{y}, []value{s.minus(s.public(pow2(f+1)), dy)})
		if e != nil {
			return Share{}, e
		}
		y, err = s.cut(label+"/y", p[0], yBits, f)
		if err != nil {
			return Share{}, err
		}
	}
	return s.reciprocalOutput(w, y, lo, hi, profile.Error)
}
