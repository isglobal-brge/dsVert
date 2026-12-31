package mpc

import (
	"encoding/json"
	"errors"
	"math/big"
	"math/bits"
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
	// Identical public numerical graphs occur once per row/event/pass. Their
	// integer bounds depend on the complete descriptors, not wire names.
	// Cache only within this sizing call; no session material is retained.
	composites := map[string]*big.Int{}
	composite := func(input, output Wire, build func() (*numericGraph, error)) error {
		input.Name, input.Owner, input.Inputs = "", "", nil
		output.Name, output.Owner, output.Inputs = "", "", nil
		encoded, err := json.Marshal([]Wire{input, output})
		if err != nil {
			return err
		}
		key := string(encoded)
		if cached := composites[key]; cached != nil {
			charge(cached)
			return nil
		}
		graph, err := build()
		if err != nil {
			return err
		}
		upper := new(big.Int)
		for _, n := range graph.nodes {
			v := new(big.Int).Lsh(n.bound.IntegerBound(), p.MaskBits+1)
			if v.Cmp(upper) > 0 {
				upper.Set(v)
			}
			if n.op == "cut" || n.op == "decompose" {
				v.Add(pow2(n.k+p.MaskBits), pow2(n.k))
				if v.Cmp(upper) > 0 {
					upper.Set(v)
				}
			}
		}
		composites[key] = upper
		charge(upper)
		return nil
	}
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
			err := composite(wires[w.Inputs[0]], w, func() (*numericGraph, error) {
				return transcendentalGraph(wires[w.Inputs[0]], w, p.MemoryBytes)
			})
			if err != nil {
				return Plan{}, err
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
			if w.Power > int(p.MemoryBytes) || w.Power < -int(p.MemoryBytes) {
				return Plan{}, errors.New("reciprocal exponent exceeds its working budget")
			}
			err := composite(wires[w.Inputs[0]], w, func() (*numericGraph, error) {
				return goldschmidtGraph(wires[w.Inputs[0]], w)
			})
			if err != nil {
				return Plan{}, err
			}
		case "newton":
			if len(w.Inputs) != 2 {
				return Plan{}, errors.New("missing Newton inputs")
			}
			input, seed := wires[w.Inputs[0]], wires[w.Inputs[1]]
			lo, ok := new(big.Int).SetString(input.Minimum, 10)
			if !ok || lo.Sign() <= 0 || w.Fraction == 0 || input.Fraction != w.Fraction || seed.Fraction != w.Fraction {
				return Plan{}, errors.New("missing Newton positive band")
			}
			// The same |1-d*y|<1 invariant as Newton: |d*y|<2 and
			// |y*(2-d*y)|<6/lower. Charge the products and masked cuts.
			integer(2*w.Fraction + 3)
			y := new(big.Rat).SetFrac(new(big.Int).Mul(big.NewInt(6), pow2(3*w.Fraction)), lo)
			upper := new(big.Int).Quo(y.Num(), y.Denom())
			upper.Add(upper, big.NewInt(1))
			integer(uint(upper.BitLen() + 1))
			seedBound, ok := new(big.Int).SetString(seed.Bound, 10)
			if !ok {
				return Plan{}, errors.New("missing Newton seed bound")
			}
			integer(uint(seedBound.BitLen() + 1))

		default:
			return Plan{}, errors.New("field sizing needs the composite operation's intermediate bounds")
		}
		wires[w.Name] = w
	}
	for _, name := range p.Exits {
		w, ok := wires[name]
		if !ok {
			return Plan{}, errors.New("unknown exit wire")
		}
		b, _ := new(big.Int).SetString(w.Bound, 10)
		k := uint(max(1, b.BitLen()))
		charge(pow2(k + p.MaskBits + uint(bits.Len(uint(len(p.Owners)-1))) + 2))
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
