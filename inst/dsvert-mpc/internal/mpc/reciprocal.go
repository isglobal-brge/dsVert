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

// Goldschmidt executes FC 2010 FPDiv with numerator one. The normalization
// power is public and the entire declared input band must fit below it. Secret
// normalization/edaBit conversion remains a separate, unavailable primitive.
func (s *Session) Goldschmidt(out string, d Share) (Share, error) {
	w, v, err := s.operation(out, "goldschmidt", d)
	if err != nil {
		return Share{}, err
	}
	lo, hi, err := s.positiveInput(d)
	if err != nil {
		return Share{}, err
	}
	f := w.Fraction
	if f == 0 || s.wires[d.name].Fraction != f || w.Power > s.field.prime.BitLen() || w.Power < -s.field.prime.BitLen() || w.Steps == 0 {
		return Share{}, errors.New("invalid reciprocal scale")
	}
	if hi.Cmp(rat2(w.Power)) > 0 {
		return Share{}, errors.New("public reciprocal normalization does not cover its band")
	}
	normError := fixed.R(0, 1)
	if w.Power > 0 {
		normError = fixed.ULP(f)
	}
	normLo := new(big.Rat).Mul(lo, rat2(-w.Power))
	normHi := new(big.Rat).Mul(hi, rat2(-w.Power))
	profile, err := fixed.GoldschmidtBand(f, w.Steps, normLo, normHi, normError)
	if err != nil {
		return Share{}, err
	}
	bound := new(big.Rat).Mul(profile.Error, rat2(-w.Power))
	if w.Power > 0 {
		bound.Add(bound, fixed.ULP(f))
	}
	claimed, ok := new(big.Rat).SetString(w.ErrorBound)
	if !ok || bound.Cmp(claimed) > 0 {
		return Share{}, errors.New("increase reciprocal precision or steps before this pass")
	}
	bitsFor := func(magnitude *big.Rat, scale uint) uint {
		b, _ := fixed.New(new(big.Rat), magnitude, new(big.Rat), scale)
		return uint(b.IntegerBound().BitLen() + 1)
	}
	yBits := bitsFor(new(big.Rat).Mul(profile.MaxY, new(big.Rat).Add(fixed.R(1, 1), profile.MaxX)), 3*f)
	xBits := bitsFor(new(big.Rat).Mul(profile.MaxX, profile.MaxX), 4*f)
	denormBits := max(bitsFor(profile.MaxY, f), uint(max(w.Power, 0))+1)
	for _, k := range []uint{yBits, xBits, denormBits} {
		if new(big.Int).Add(pow2(k+s.plan.MaskBits), pow2(k)).Cmp(s.field.prime) >= 0 {
			return Share{}, errors.New("reciprocal intermediates require a larger field")
		}
	}
	b := v[0]
	if w.Power > 0 {
		inBound, _ := new(big.Int).SetString(s.wires[d.name].Bound, 10)
		b, err = s.cut(out+"/normalize", b, uint(inBound.BitLen()+1), uint(w.Power))
		if err != nil {
			return Share{}, err
		}
	} else if w.Power < 0 {
		b = s.times(b, pow2(uint(-w.Power)))
	}
	A := new(big.Int).Mul(big.NewInt(14571), pow2(f))
	A.Add(A, big.NewInt(2500)).Quo(A, big.NewInt(5000))
	y := s.minus(s.public(A), s.times(b, big.NewInt(2)))
	bw, err := s.products(out+"/initial", []value{b}, []value{y})
	if err != nil {
		return Share{}, err
	}
	x := s.minus(s.public(pow2(2*f)), bw[0])
	for i := uint(0); i < w.Steps; i++ {
		label := fmt.Sprintf("%s/step/%d", out, i)
		left, right := []value{y}, []value{s.plus(s.public(pow2(2*f)), x)}
		if i+1 < w.Steps {
			left = append(left, x)
			right = append(right, x)
		}
		products, e := s.products(label, left, right)
		if e != nil {
			return Share{}, e
		}
		y, err = s.cut(label+"/y", products[0], yBits, 2*f)
		if err != nil {
			return Share{}, err
		}
		if i+1 < w.Steps {
			x, err = s.cut(label+"/x", products[1], xBits, 2*f)
			if err != nil {
				return Share{}, err
			}
		}
	}
	if w.Power > 0 {
		y, err = s.cut(out+"/denormalize", y, denormBits, uint(w.Power))
		if err != nil {
			return Share{}, err
		}
	} else if w.Power < 0 {
		y = s.times(y, pow2(uint(-w.Power)))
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
	if new(big.Int).Add(pow2(4*f+8+s.plan.MaskBits), pow2(4*f+8)).Cmp(s.field.prime) >= 0 {
		return Share{}, errors.New("Newton intermediates require a larger field")
	}
	damping := uint(0)
	maxProduct := new(big.Rat).Mul(hi, previous.high)
	for maxProduct.Cmp(fixed.R(2, 1)) >= 0 {
		maxProduct.Quo(maxProduct, fixed.R(2, 1))
		damping++
	}
	minProduct := new(big.Rat).Mul(lo, previous.low)
	minProduct.Mul(minProduct, rat2(-int(damping)))
	r := new(big.Rat).Abs(new(big.Rat).Sub(fixed.R(1, 1), minProduct))
	highResidual := new(big.Rat).Abs(new(big.Rat).Sub(fixed.R(1, 1), maxProduct))
	if highResidual.Cmp(r) > 0 {
		r = highResidual
	}
	if damping > 0 {
		r.Add(r, new(big.Rat).Mul(hi, fixed.ULP(f)))
	}
	if previous.denominator == d.name {
		// The same live denominator is the zero-change band, so retain the
		// previous error relation instead of discarding it into a box bound.
		damping = 0
		r = new(big.Rat).Mul(hi, previous.error)
	}
	profile, err := fixed.Newton(f, w.Steps, lo, hi, r)
	if err != nil {
		return Share{}, err
	}
	claimed, valid := new(big.Rat).SetString(w.ErrorBound)
	if !valid || profile.Error.Cmp(claimed) > 0 {
		return Share{}, errors.New("increase warm reciprocal precision or steps before this pass")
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
		dy, e := s.cut(label+"/dy", p[0], 4*f+8, f)
		if e != nil {
			return Share{}, e
		}
		p, e = s.products(label+"/y", []value{y}, []value{s.minus(s.public(pow2(f+1)), dy)})
		if e != nil {
			return Share{}, e
		}
		y, err = s.cut(label+"/y", p[0], 4*f+8, f)
		if err != nil {
			return Share{}, err
		}
	}
	return s.reciprocalOutput(w, y, lo, hi, profile.Error)
}
