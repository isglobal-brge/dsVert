package fixed

import "errors"
import "math/big"

type Reciprocal struct {
	Fraction              uint
	Steps                 uint
	Error                 *big.Rat
	Residual              *big.Rat
	Products, Truncations uint64
	MaxY, MaxX            *big.Rat
}

// Goldschmidt bounds FC 2010 FPDiv with numerator one and an already publicly
// normalized positive denominator in [1/2,1]. Norm's binary conversion is a
// separate dependency. InputError includes any normalization truncation.
func Goldschmidt(f, steps uint, inputError *big.Rat) (Reciprocal, error) {
	return GoldschmidtBand(f, steps, R(1, 2), R(1, 1), inputError)
}

// GoldschmidtBand uses the same published linear initializer and iteration on
// a wider positive public band. Public normalization may leave a denominator
// below 1/2; its actual residual extrema determine the larger fixed schedule.
// This changes only numerical planning, without a secret normalization step.
func GoldschmidtBand(f, steps uint, lower, upper, inputError *big.Rat) (Reciprocal, error) {
	if f < 1 || steps < 1 || inputError == nil || inputError.Sign() < 0 || inputError.Cmp(R(1, 4)) >= 0 {
		return Reciprocal{}, errors.New("invalid normalized reciprocal domain")
	}
	if lower == nil || upper == nil || lower.Sign() <= 0 || lower.Cmp(upper) > 0 || upper.Cmp(R(1, 1)) > 0 {
		return Reciprocal{}, errors.New("invalid positive reciprocal band")
	}
	A := R(14571, 5000)
	// Quantizing the published linear initializer contributes at most half ulp.
	ew := add(div(ULP(f), R(2, 1)), mul(R(2, 1), inputError))
	wmax := sub(A, mul(R(2, 1), lower))
	ex := add(add(mul(upper, ew), mul(wmax, inputError)), mul(ew, inputError))
	ey := rat(ew)
	// Exact extrema of 1-x(A-2x) on [1/2,1], including its stationary point.
	residual := func(x *big.Rat) *big.Rat { return abs(sub(R(1, 1), mul(x, sub(A, mul(R(2, 1), x))))) }
	r0 := max(residual(lower), residual(upper))
	vertex := div(A, R(4, 1))
	if vertex.Cmp(lower) >= 0 && vertex.Cmp(upper) <= 0 {
		r0 = max(r0, residual(vertex))
	}
	if r0.Cmp(R(1, 1)) >= 0 {
		return Reciprocal{}, errors.New("initializer cannot certify contraction")
	}
	r := rat(r0)
	maxY, maxX := add(wmax, ew), add(r, ex)
	for i := uint(0); i < steps; i++ {
		ymax := div(add(R(1, 1), r), lower)
		maxY = max(maxY, add(ymax, ey))
		maxX = max(maxX, add(r, ex))
		ey = add(add(add(mul(ey, add(R(1, 1), r)), mul(ymax, ex)), mul(ey, ex)), ULP(f))
		ey = upperBound(ey, 2*f+64)
		if i+1 < steps {
			ex = add(add(mul(mul(R(2, 1), r), ex), mul(ex, ex)), ULP(2*f))
			ex = upperBound(ex, 2*f+64)
		}
		r = upperBound(mul(r, r), 2*f+64)
	}
	maxY = max(maxY, add(div(add(R(1, 1), r), lower), ey))
	return Reciprocal{Fraction: f, Steps: steps, Error: add(ey, div(r, lower)), Residual: r, Products: uint64(2 * steps), Truncations: uint64(2*steps - 1), MaxY: maxY, MaxX: maxX}, nil
}

// Newton bounds y <- y(2-dy) for a positive denominator >= lower and an
// initial relative residual <= residual. All bounds are public and scheduled
// before the pass. Each product is rescaled once at f fraction bits.
func Newton(f, steps uint, lower, upper, residual *big.Rat) (Reciprocal, error) {
	if f < 1 || steps < 1 || lower == nil || upper == nil || residual == nil || lower.Sign() <= 0 || lower.Cmp(upper) > 0 || residual.Sign() < 0 || residual.Cmp(R(1, 1)) >= 0 {
		return Reciprocal{}, errors.New("Newton needs a positive band and residual below one")
	}
	r := rat(residual)
	u := ULP(f)
	maxY := div(add(R(1, 1), r), lower)
	for i := uint(0); i < steps; i++ {
		// y's magnitude follows from |1-dy|<=r, retaining its correlation
		// with d. Rounding dy perturbs the correction by at most one ulp.
		ymax := div(add(R(1, 1), r), lower)
		maxY = max(maxY, ymax)
		r = add(mul(r, r), mul(upper, mul(add(ymax, R(1, 1)), u)))
		r = upperBound(r, 2*f+64)
		if r.Cmp(R(1, 1)) >= 0 {
			return Reciprocal{}, errors.New("precision cannot certify Newton contraction")
		}
	}
	return Reciprocal{Fraction: f, Steps: steps, Error: div(r, lower), Residual: r, Products: uint64(2 * steps), Truncations: uint64(2 * steps), MaxY: maxY}, nil
}

// NewtonSeed fixes public damping and the initial residual from a certified
// positive seed interval and the next denominator band. No secret chooses a
// shift or iteration count. The caller can feed this residual to NewtonSchedule.
func NewtonSeed(f uint, lower, upper, seedLower, seedUpper *big.Rat) (uint, *big.Rat, error) {
	if f == 0 || lower == nil || upper == nil || seedLower == nil || seedUpper == nil || lower.Sign() <= 0 || lower.Cmp(upper) > 0 || seedLower.Sign() <= 0 || seedLower.Cmp(seedUpper) > 0 {
		return 0, nil, errors.New("invalid warm reciprocal bands")
	}
	damping := uint(0)
	maxProduct := mul(upper, seedUpper)
	for maxProduct.Cmp(R(2, 1)) >= 0 {
		maxProduct.Quo(maxProduct, R(2, 1))
		damping++
	}
	minProduct := mul(mul(lower, seedLower), ULP(damping))
	r := max(abs(sub(R(1, 1), minProduct)), abs(sub(R(1, 1), maxProduct)))
	if damping > 0 {
		r.Add(r, mul(upper, ULP(f)))
	}
	if r.Cmp(R(1, 1)) >= 0 {
		return 0, nil, ErrPrecision
	}
	return damping, r, nil
}

// NewtonSchedule fixes the step count from the public residual band. A stalled
// rounding bound requests greater precision, never a data-dependent loop.
func NewtonSchedule(f uint, lower, upper, residual, target *big.Rat) (Reciprocal, error) {
	if target == nil || target.Sign() <= 0 {
		return Reciprocal{}, errors.New("invalid reciprocal target")
	}
	previous := new(big.Rat).SetInt64(1)
	for steps := uint(1); ; steps++ {
		p, err := Newton(f, steps, lower, upper, residual)
		if err != nil {
			return Reciprocal{}, err
		}
		if p.Error.Cmp(target) <= 0 {
			return p, nil
		}
		if p.Residual.Cmp(previous) >= 0 {
			return Reciprocal{}, ErrPrecision
		}
		previous = p.Residual
	}
}

func GoldschmidtSchedule(f uint, lower, upper, inputError, target *big.Rat) (Reciprocal, error) {
	if target == nil || target.Sign() <= 0 {
		return Reciprocal{}, errors.New("invalid reciprocal target")
	}
	var previous *big.Rat
	for steps := uint(1); ; steps++ {
		p, err := GoldschmidtBand(f, steps, lower, upper, inputError)
		if err != nil {
			return Reciprocal{}, err
		}
		if p.Error.Cmp(target) <= 0 {
			return p, nil
		}
		if previous != nil && p.Error.Cmp(previous) >= 0 {
			return Reciprocal{}, ErrPrecision
		}
		previous = p.Error
	}
}
