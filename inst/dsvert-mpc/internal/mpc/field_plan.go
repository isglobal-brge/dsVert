package mpc

import (
	"errors"
	"math/big"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

// WithSizedField chooses a byte-aligned prime from the complete public integer
// bounds of the supported graph. The 64-bit masking margin and the existing
// 128-bit minimum field profile stay fixed. It does not infer a range from data.
// A composite operation without an enumerated intermediate bound is refused.
func (p Plan) WithSizedField() (Plan, error) {
	if p.MaskBits < 64 || p.CheckBits < 40 || p.OTBits != 128 {
		return Plan{}, errors.New("invalid sizing parameters")
	}
	limit := new(big.Int)
	charge := func(v *big.Int) {
		if v.Cmp(limit) > 0 {
			limit.Set(v)
		}
	}
	integer := func(k uint) { charge(new(big.Int).Add(pow2(k+p.MaskBits), pow2(k))) }
	wires := map[string]Wire{}
	for _, w := range p.Wires {
		b, ok := new(big.Int).SetString(w.Bound, 10)
		if !ok || b.Sign() < 0 {
			return Plan{}, errors.New("missing integer bound")
		}
		charge(new(big.Int).Lsh(b, p.MaskBits+1))
		switch w.Op {
		case "input", "add", "mul", "scale", "affine":
		case "exp", "exp2", "log", "log2":
			if len(w.Inputs) != 1 {
				return Plan{}, errors.New("missing transcendental input")
			}
			graph, err := transcendentalGraph(wires[w.Inputs[0]], w, p.MemoryBytes)
			if err != nil {
				return Plan{}, err
			}
			for _, n := range graph.nodes {
				charge(new(big.Int).Lsh(n.bound.IntegerBound(), p.MaskBits+1))
				if n.op == "cut" || n.op == "decompose" {
					integer(n.k)
				}
			}
		case "truncpr", "ltz", "eqz":
			if w.IntegerBits < 2 {
				return Plan{}, errors.New("missing integer width")
			}
			integer(w.IntegerBits)
		case "goldschmidt":
			if len(w.Inputs) != 1 {
				return Plan{}, errors.New("missing reciprocal input")
			}
			in, ok := wires[w.Inputs[0]]
			if !ok || w.Fraction != in.Fraction || w.Fraction == 0 {
				return Plan{}, errors.New("invalid reciprocal scale")
			}
			lo, ok := new(big.Int).SetString(in.Minimum, 10)
			hi, good := new(big.Int).SetString(in.Bound, 10)
			if !ok || !good || lo.Sign() <= 0 || lo.Cmp(hi) > 0 {
				return Plan{}, errors.New("missing positive denominator range")
			}
			scale := new(big.Rat).Mul(fixed.ULP(w.Fraction), rat2(-w.Power))
			normError := fixed.R(0, 1)
			if w.Power > 0 {
				normError = fixed.ULP(w.Fraction)
				integer(uint(hi.BitLen() + 1))
			}
			profile, err := fixed.GoldschmidtBand(w.Fraction, w.Steps, new(big.Rat).Mul(new(big.Rat).SetInt(lo), scale), new(big.Rat).Mul(new(big.Rat).SetInt(hi), scale), normError)
			if err != nil {
				return Plan{}, err
			}
			bitsFor := func(magnitude *big.Rat, scale uint) uint {
				b, _ := fixed.New(new(big.Rat), magnitude, new(big.Rat), scale)
				return uint(b.IntegerBound().BitLen() + 1)
			}
			integer(bitsFor(new(big.Rat).Mul(profile.MaxY, new(big.Rat).Add(fixed.R(1, 1), profile.MaxX)), 3*w.Fraction))
			integer(bitsFor(new(big.Rat).Mul(profile.MaxX, profile.MaxX), 4*w.Fraction))
			integer(max(bitsFor(profile.MaxY, w.Fraction), uint(max(w.Power, 0))+1))
		default:
			return Plan{}, errors.New("field sizing needs the composite operation's intermediate bounds")
		}
		wires[w.Name] = w
	}
	bits := max(128, (limit.BitLen()+7)/8*8)
	for {
		candidate := new(big.Int).Sub(pow2(uint(bits)), big.NewInt(1))
		for candidate.Cmp(limit) > 0 {
			if candidate.ProbablyPrime(64) {
				p.Prime = candidate.String()
				if _, _, err := p.validate(); err != nil {
					return Plan{}, err
				}
				return p, nil
			}
			candidate.Sub(candidate, big.NewInt(2))
		}
		bits += 8
	}
}
