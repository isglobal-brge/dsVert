package mpc

import (
	"errors"
	"math/big"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

func transcendentalGraph(input Wire, w Wire, memory uint64) (*numericGraph, error) {
	if input.Op != "input" {
		return nil, errors.New("transcendental range needs a declared owner input")
	}
	g := &numericGraph{fraction: w.Fraction}
	f := w.Fraction
	if f == 0 || f != input.Fraction || w.Steps == 0 {
		return nil, errors.New("invalid transcendental precision")
	}
	if uint64(w.Terms) > memory/4096 || uint64(f) > memory/4096 {
		return nil, errors.New("numerical precision or terms exceed the working budget")
	}
	maximum, ok := new(big.Int).SetString(input.Bound, 10)
	if !ok {
		return nil, ErrSchedule
	}
	hi := new(big.Rat).Mul(new(big.Rat).SetInt(maximum), fixed.ULP(f))
	lo := new(big.Rat).Neg(hi)
	if input.Minimum != "" {
		minimum, ok := new(big.Int).SetString(input.Minimum, 10)
		if !ok {
			return nil, ErrSchedule
		}
		lo = new(big.Rat).Mul(new(big.Rat).SetInt(minimum), fixed.ULP(f))
	}
	if maximum.Sign() < 0 || lo.Cmp(hi) > 0 {
		return nil, errors.New("invalid transcendental input range")
	}
	inputError, err := declaredInputError(input)
	if err != nil {
		return nil, err
	}
	propagated, err := transcendentalPerturbation(w.Op, lo, hi, inputError, memory)
	if err != nil {
		return nil, err
	}
	a := g.node(numericNode{op: "input", bound: exactBound(lo, hi, f)})
	switch w.Op {
	case "exp2", "exp":
		conversionError := fixed.R(0, 1)
		if w.Op == "exp" {
			ln2, e := fixed.LogTwoPrecision(f)
			inv := new(big.Rat).Inv(ln2)
			constant := g.public(inv, f)
			b := g.bound(constant)
			l, h := b.Range()
			ce := new(big.Rat).Quo(e, new(big.Rat).Mul(ln2, new(big.Rat).Sub(ln2, e)))
			ce.Add(ce, b.Error())
			cb, _ := fixed.New(l, h, ce, f)
			constant = g.rebound(constant, cb)
			a = g.product(a, constant)
			conversionError = g.bound(a).Error()
			l, h = g.bound(a).Range()
			a = g.rebound(a, exactBound(new(big.Rat).Sub(l, conversionError), new(big.Rat).Add(h, conversionError), f))
		}
		magnitude := g.bound(a).RepresentedMagnitude()
		integer := new(big.Int).Quo(magnitude.Num(), magnitude.Denom())
		ceil := new(big.Int).Set(integer)
		if new(big.Rat).SetInt(integer).Cmp(magnitude) < 0 {
			ceil.Add(ceil, big.NewInt(1))
		}
		if !ceil.IsUint64() || ceil.Uint64() > memory*8 {
			return nil, errors.New("exponential range exceeds its memory budget")
		}
		power := uint(ceil.Uint64())
		bits := g.decompose(a)
		sign := bits[len(bits)-1]
		abs := g.mul(g.sub(g.public(fixed.R(1, 1), 0), g.mul(g.public(fixed.R(2, 1), 0), sign)), a)
		abs = g.rebound(abs, exactBound(fixed.R(0, 1), magnitude, f))
		bits = g.decompose(abs)
		fraction := g.public(fixed.R(0, 1), f)
		for i := uint(0); i < f && int(i) < len(bits)-1; i++ {
			fraction = g.add(fraction, g.mul(bits[i], g.public(rat2(int(i)-int(f)), f)))
		}
		fraction = g.rebound(fraction, exactBound(fixed.R(0, 1), fixed.R(1, 1), f))
		factor := g.public(fixed.R(1, 1), 0)
		for i := int(f); i < len(bits)-1; i++ {
			shift := uint(1) << uint(i-int(f))
			term := g.add(g.public(fixed.R(1, 1), 0), g.mul(bits[i], g.public(new(big.Rat).SetInt(new(big.Int).Sub(pow2(shift), big.NewInt(1))), 0)))
			factor = g.mul(factor, term)
			factor = g.rebound(factor, exactBound(fixed.R(1, 1), new(big.Rat).SetInt(pow2(power)), 0))
		}
		var kernel int
		ep, _ := fixed.NormalizedApproximationErrors()
		if w.Terms == 0 {
			kernel = g.horner(fraction, "exp2")
		} else {
			coefficients, error, err := fixed.RefinedKernel("exp2", w.Terms)
			if err != nil {
				return nil, err
			}
			kernel, ep = g.polynomial(fraction, coefficients), error
		}
		bound := g.bound(kernel)
		l, h := bound.Range()
		b, _ := fixed.New(l, h, new(big.Rat).Add(bound.Error(), ep), f)
		kernel = g.rebound(kernel, b)
		result := g.mul(kernel, factor)
		be := g.bound(result).Error()
		resultBound, _ := fixed.New(fixed.R(1, 1), new(big.Rat).SetInt(pow2(power)), be, f)
		result = g.rebound(result, resultBound)
		inverse := g.inverse(result, w.Steps)
		if g.err != nil {
			return nil, g.err
		}
		selected := g.add(result, g.mul(sign, g.sub(inverse, result)))
		errBound := be
		if g.bound(inverse).Error().Cmp(errBound) > 0 {
			errBound = g.bound(inverse).Error()
		}
		errBound = new(big.Rat).Add(errBound, new(big.Rat).Mul(new(big.Rat).SetInt(pow2(power)), conversionError))
		final, _ := fixed.New(rat2(-int(power)), rat2(int(power)), errBound, f)
		g.output = g.rebound(selected, final)
	case "log2", "log":
		if lo.Sign() <= 0 {
			return nil, errors.New("logarithm requires a declared positive input range")
		}
		bits := g.decompose(a)
		length := max(uint(len(bits)-1), f)
		none := g.public(fixed.R(1, 1), 0)
		factor, exponent := g.public(fixed.R(0, 1), 0), g.public(fixed.R(0, 1), 0)
		for i := len(bits) - 2; i >= 0; i-- {
			leading := g.mul(bits[i], none)
			leading = g.rebound(leading, exactBound(fixed.R(0, 1), fixed.R(1, 1), 0))
			none = g.sub(none, leading)
			none = g.rebound(none, exactBound(fixed.R(0, 1), fixed.R(1, 1), 0))
			factor = g.add(factor, g.mul(leading, g.public(rat2(int(length)-1-i), 0)))
			exponent = g.add(exponent, g.mul(leading, g.public(fixed.R(int64(i)+1-int64(f), 1), 0)))
		}
		factor = g.rebound(factor, exactBound(fixed.R(1, 1), rat2(int(length)-1), 0))
		normalized := g.shift(g.mul(a, factor), int(length-f))
		normalError := fixed.R(0, 1)
		if length > f {
			normalError = fixed.ULP(f)
		}
		normalizedBound, _ := fixed.New(fixed.R(1, 2), fixed.R(1, 1), normalError, f)
		normalized = g.rebound(normalized, normalizedBound)
		var ratio int
		_, approx := fixed.NormalizedApproximationErrors()
		if w.Terms == 0 {
			numerator := g.horner(normalized, "log2-p")
			denominator := g.horner(normalized, "log2-q")
			inverse := g.inverse(denominator, w.Steps)
			if g.err != nil {
				return nil, g.err
			}
			ratio = g.product(numerator, inverse)
		} else {
			coefficients, error, err := fixed.RefinedKernel("log2", w.Terms)
			if err != nil {
				return nil, err
			}
			ratio = g.polynomial(g.sub(normalized, g.public(fixed.R(1, 1), f)), coefficients)
			approx = error
		}
		// The exponent is selected from the exact integer's leading bit. It has
		// no rounding error. Only the normalized kernel has approximation error.
		exponent = g.rebound(exponent, exactBound(fixed.R(int64(ceilLog2(lo)), 1), fixed.R(int64(ceilLog2(hi)+1), 1), 0))
		sum := g.add(ratio, g.mul(exponent, g.public(fixed.R(1, 1), f)))
		result, _ := fixed.New(fixed.R(int64(ceilLog2(lo)-1), 1), fixed.R(int64(ceilLog2(hi)), 1), new(big.Rat).Add(g.bound(sum).Error(), approx), f)
		sum = g.rebound(sum, result)
		if w.Op == "log" {
			ln2, error := fixed.LogTwoPrecision(f)
			constant := g.public(ln2, f)
			b := g.bound(constant)
			l, h := b.Range()
			cb, _ := fixed.New(l, h, new(big.Rat).Add(b.Error(), error), f)
			constant = g.rebound(constant, cb)
			sum = g.product(sum, constant)
		}
		g.output = sum
	default:
		return nil, errors.New("unknown transcendental operation")
	}
	if g.err != nil {
		return nil, g.err
	}
	// Bit decomposition acts on the exact represented input. Charge the
	// distance to the mathematical input separately, over the whole band;
	// uncertainty can cross a sign or exponent boundary without changing the
	// public schedule or assuming that either secret branch is known.
	if propagated.Sign() > 0 {
		result := g.bound(g.output)
		l, h := result.Range()
		bound, _ := fixed.New(new(big.Rat).Sub(l, propagated), new(big.Rat).Add(h, propagated), new(big.Rat).Add(result.Error(), propagated), f)
		g.output = g.rebound(g.output, bound)
	}
	return g, nil
}

func declaredInputError(input Wire) (*big.Rat, error) {
	if input.ErrorBound == "" {
		return new(big.Rat), nil
	}
	e, ok := new(big.Rat).SetString(input.ErrorBound)
	if !ok || e.Sign() < 0 {
		return nil, errors.New("invalid declared input uncertainty")
	}
	return e, nil
}

// Mean-value bounds on the represented interval expanded by the input error.
// ln(2)>1/2 and ln(2)<1 suffice for conservative dyadic exp bounds.
func transcendentalPerturbation(op string, lo, hi, epsilon *big.Rat, memory uint64) (*big.Rat, error) {
	if epsilon.Sign() == 0 {
		return new(big.Rat), nil
	}
	switch op {
	case "log", "log2":
		lower := new(big.Rat).Sub(lo, epsilon)
		if lower.Sign() <= 0 {
			return nil, errors.New("logarithm input uncertainty reaches zero")
		}
		bound := new(big.Rat).Quo(epsilon, lower)
		if op == "log2" {
			ln2, error := fixed.LogTwo()
			bound.Quo(bound, new(big.Rat).Sub(ln2, error))
		}
		return bound, nil
	case "exp", "exp2":
		exponent := new(big.Rat).Add(hi, epsilon)
		if op == "exp" {
			exponent.Mul(exponent, fixed.R(2, 1))
		}
		if exponent.Sign() < 0 {
			exponent.SetInt64(0)
		}
		power, remainder := new(big.Int).QuoRem(exponent.Num(), exponent.Denom(), new(big.Int))
		if remainder.Sign() > 0 {
			power.Add(power, big.NewInt(1))
		}
		if !power.IsUint64() || power.Uint64() > memory*8 {
			return nil, errors.New("input uncertainty exceeds the exponential working budget")
		}
		return new(big.Rat).Mul(epsilon, new(big.Rat).SetInt(pow2(uint(power.Uint64())))), nil
	}
	return nil, ErrSchedule
}

// TranscendentalBound compiles the full public graph, including secret range
// reduction, kernel coefficients, all products/truncations and reciprocals.
// Input quantization belongs to the enclosing fit certificate.
func TranscendentalBound(input Wire, op string, fraction, steps uint, memory uint64) (fixed.Bound, error) {
	g, err := transcendentalGraph(input, Wire{Op: op, Fraction: fraction, Steps: steps}, memory)
	if err != nil {
		return fixed.Bound{}, err
	}
	return g.bound(g.output), nil
}

// TranscendentalSchedule raises precision and the public reciprocal schedule
// before any input is quantized or preprocessing starts. It returns the input
// scale that the owner must use. WithSizedField then sizes the complete graph.
// If the published table reaches its approximation floor, the scheduler uses
// public Taylor coefficients of increasing degree in the same Horner graph.
func TranscendentalSchedule(input Wire, output, op string, target *big.Rat, memory uint64) (Wire, Wire, error) {
	if op != "exp" && op != "exp2" && op != "log" && op != "log2" {
		return Wire{}, Wire{}, errors.New("unknown transcendental operation")
	}
	if target == nil || target.Sign() <= 0 || input.Op != "input" {
		return Wire{}, Wire{}, errors.New("invalid transcendental target")
	}
	maximum, ok := new(big.Int).SetString(input.Bound, 10)
	if !ok {
		return Wire{}, Wire{}, ErrSchedule
	}
	realMax := new(big.Rat).Mul(new(big.Rat).SetInt(maximum), fixed.ULP(input.Fraction))
	var realMin *big.Rat
	if input.Minimum != "" {
		minimum, ok := new(big.Int).SetString(input.Minimum, 10)
		if !ok {
			return Wire{}, Wire{}, ErrSchedule
		}
		realMin = new(big.Rat).Mul(new(big.Rat).SetInt(minimum), fixed.ULP(input.Fraction))
	}
	if (op == "log" || op == "log2") && (realMin == nil || realMin.Sign() <= 0) {
		return Wire{}, Wire{}, errors.New("logarithm requires a declared positive input range")
	}
	sourceError, err := declaredInputError(input)
	if err != nil {
		return Wire{}, Wire{}, err
	}
	lower := realMin
	if lower == nil {
		lower = new(big.Rat).Neg(realMax)
	}
	floor, err := transcendentalPerturbation(op, lower, realMax, sourceError, memory)
	if err != nil {
		return Wire{}, Wire{}, err
	}
	if floor.Cmp(target) >= 0 {
		return Wire{}, Wire{}, errors.New("refine upstream input uncertainty before this operation")
	}
	var previous *big.Rat
	refine := false
	for f := max(uint(32), input.Fraction); ; f += 8 {
		if uint64(f)*4096 > memory {
			return Wire{}, Wire{}, errors.New("numerical precision exceeds its working budget")
		}
		scaled := new(big.Rat).Mul(realMax, rat2(int(f)))
		integer, remainder := new(big.Int).QuoRem(scaled.Num(), scaled.Denom(), new(big.Int))
		if remainder.Sign() > 0 {
			integer.Add(integer, big.NewInt(1))
		}
		in := input
		in.Fraction = f
		in.Bound = integer.String()
		// Owners quantize once, at the selected scale, using nearest rounding.
		// A supplied source error is additional to this quantization charge.
		in.ErrorBound = new(big.Rat).Add(sourceError, new(big.Rat).Quo(fixed.ULP(f), fixed.R(2, 1))).RatString()
		if realMin != nil {
			scaled = new(big.Rat).Mul(realMin, rat2(int(f)))
			integer, remainder = new(big.Int).QuoRem(scaled.Num(), scaled.Denom(), new(big.Int))
			if remainder.Sign() < 0 {
				integer.Sub(integer, big.NewInt(1))
			}
			in.Minimum = integer.String()
		}
		terms := uint(0)
		if refine {
			terms = f
		}
		var best *big.Rat
		for steps := uint(1); ; steps++ {
			if uint64(steps)*4096 > memory {
				return Wire{}, Wire{}, errors.New("reciprocal schedule exceeds its working budget")
			}
			operation := Wire{Name: output, Op: op, Inputs: []string{in.Name}, Fraction: f, Steps: steps, Terms: terms}
			graph, err := transcendentalGraph(in, operation, memory)
			if err != nil {
				break
			}
			bound := graph.bound(graph.output)
			error := bound.Error()
			if error.Cmp(target) <= 0 {
				operation.Bound, operation.ErrorBound = bound.IntegerBound().String(), error.RatString()
				return in, operation, nil
			}
			if best != nil && error.Cmp(best) >= 0 {
				break
			}
			best = error
		}
		if !refine && best != nil && previous != nil {
			improvement := new(big.Rat).Sub(previous, best)
			if improvement.Cmp(new(big.Rat).Quo(target, fixed.R(1024, 1))) <= 0 {
				refine = true
			}
		}
		previous = best
	}
}
func (s *Session) Transcendental(out string, a Share) (Share, error) {
	op := s.wires[out].Op
	if op != "exp" && op != "exp2" && op != "log" && op != "log2" {
		return Share{}, ErrSchedule
	}
	w, v, err := s.operation(out, op, a)
	if err != nil {
		return Share{}, err
	}
	g, err := transcendentalGraph(s.wires[a.name], w, s.plan.MemoryBytes)
	if err != nil {
		return Share{}, err
	}
	if err = g.fits(s.plan); err != nil {
		return Share{}, err
	}
	claimed, ok := new(big.Rat).SetString(w.ErrorBound)
	bound, _ := new(big.Int).SetString(w.Bound, 10)
	if !ok || claimed.Sign() < 0 || g.bound(g.output).Error().Cmp(claimed) > 0 || g.bound(g.output).IntegerBound().Cmp(bound) > 0 {
		return Share{}, errors.New("transcendental operation exceeds its planned certificate")
	}
	result, err := g.evaluate(s, out, v[0])
	if err != nil {
		return Share{}, err
	}
	return s.store(out, result), nil
}
