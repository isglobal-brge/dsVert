// Package fixed carries exact public range and error bounds. It contains no
// secrets, floating-point bound arithmetic, or production entry mechanism.
package fixed

import (
	"errors"
	"math/big"
)

var ErrPrecision = errors.New("increase fraction bits to meet the numerical target")

func rat(x *big.Rat) *big.Rat    { return new(big.Rat).Set(x) }
func add(a, b *big.Rat) *big.Rat { return new(big.Rat).Add(a, b) }
func sub(a, b *big.Rat) *big.Rat { return new(big.Rat).Sub(a, b) }
func mul(a, b *big.Rat) *big.Rat { return new(big.Rat).Mul(a, b) }
func div(a, b *big.Rat) *big.Rat { return new(big.Rat).Quo(a, b) }
func abs(a *big.Rat) *big.Rat    { return new(big.Rat).Abs(a) }
func max(a, b *big.Rat) *big.Rat {
	if a.Cmp(b) > 0 {
		return rat(a)
	}
	return rat(b)
}
func R(n, d int64) *big.Rat { return new(big.Rat).SetFrac64(n, d) }
func ULP(f uint) *big.Rat {
	return new(big.Rat).SetFrac(big.NewInt(1), new(big.Int).Lsh(big.NewInt(1), f))
}

// Round public upper bounds upwards to a dyadic grid, keeping long fixed
// schedules bounded in memory without understating their propagated error.
func upperBound(x *big.Rat, bits uint) *big.Rat {
	unit := ULP(bits)
	y := div(x, unit)
	q, r := new(big.Int).QuoRem(y.Num(), y.Denom(), new(big.Int))
	if r.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	return mul(new(big.Rat).SetInt(q), unit)
}

// Bound encloses the ideal value in [lo,hi], and the absolute distance between
// ideal and represented values by error. All accessors return independent data.
type Bound struct {
	lo, hi, error *big.Rat
	fraction      uint
}

func New(lo, hi, err *big.Rat, fraction uint) (Bound, error) {
	if lo == nil || hi == nil || err == nil || lo.Cmp(hi) > 0 || err.Sign() < 0 {
		return Bound{}, errors.New("invalid fixed-point enclosure")
	}
	return Bound{rat(lo), rat(hi), rat(err), fraction}, nil
}
func (b Bound) Range() (*big.Rat, *big.Rat)    { return rat(b.lo), rat(b.hi) }
func (b Bound) Error() *big.Rat                { return rat(b.error) }
func (b Bound) Fraction() uint                 { return b.fraction }
func (b Bound) Magnitude() *big.Rat            { return max(abs(b.lo), abs(b.hi)) }
func (b Bound) RepresentedMagnitude() *big.Rat { return add(b.Magnitude(), b.error) }
func (b Bound) IntegerBound() *big.Int {
	x := div(b.RepresentedMagnitude(), ULP(b.fraction))
	q, r := new(big.Int).QuoRem(x.Num(), x.Denom(), new(big.Int))
	if r.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	return q
}
func (b Bound) Fits(prime *big.Int, mask uint) bool {
	if prime == nil || prime.Sign() <= 0 || mask < 64 || mask >= uint(prime.BitLen()) {
		return false
	}
	return new(big.Int).Lsh(b.IntegerBound(), mask+1).Cmp(prime) < 0
}
func Add(a, b Bound) (Bound, error) {
	if a.fraction != b.fraction {
		return Bound{}, errors.New("addition scales differ")
	}
	return New(add(a.lo, b.lo), add(a.hi, b.hi), add(a.error, b.error), a.fraction)
}
func Multiply(a, b Bound) Bound {
	values := []*big.Rat{mul(a.lo, b.lo), mul(a.lo, b.hi), mul(a.hi, b.lo), mul(a.hi, b.hi)}
	lo, hi := rat(values[0]), rat(values[0])
	for _, v := range values[1:] {
		if v.Cmp(lo) < 0 {
			lo = rat(v)
		}
		if v.Cmp(hi) > 0 {
			hi = rat(v)
		}
	}
	e := add(add(mul(a.Magnitude(), b.error), mul(b.Magnitude(), a.error)), mul(a.error, b.error))
	out, _ := New(lo, hi, e, a.fraction+b.fraction)
	return out
}

// Rescale charges the worst-case TruncPr error, not its average or variance.
// Exact integer products retain their enlarged fraction and skip this method.
func Rescale(a Bound, fraction uint) (Bound, error) {
	if fraction > a.fraction {
		return Bound{}, errors.New("truncation cannot add fraction bits")
	}
	e := a.Error()
	if fraction < a.fraction {
		e = add(e, ULP(fraction))
	}
	return New(a.lo, a.hi, e, fraction)
}

// Binary64Error charges the exact conversion of a released rational value.
func Binary64Error(x *big.Rat) (float64, *big.Rat, error) {
	v, _ := x.Float64()
	back := new(big.Rat).SetFloat64(v)
	if back == nil {
		return 0, nil, errors.New("released value exceeds binary64")
	}
	return v, abs(sub(x, back)), nil
}

type Candidate struct {
	Fraction uint
	Prime    *big.Int
	Outputs  []Bound
	Work     uint64
}

// Adapt rebuilds the public graph at increasing precision and picks the first
// configured prime that fits every intermediate. It never silently lowers the
// mask margin or changes a family/data specification to obtain a certificate.
func Adapt(start, increment uint, primes []*big.Int, target *big.Rat, build func(uint) ([]Bound, []Bound, uint64, error)) (Candidate, error) {
	if increment == 0 || target == nil || target.Sign() <= 0 || len(primes) == 0 || build == nil {
		return Candidate{}, errors.New("invalid adaptive precision request")
	}
	maxBits := 0
	for _, p := range primes {
		if p == nil || !p.ProbablyPrime(64) {
			return Candidate{}, errors.New("configured field is not prime")
		}
		if p.BitLen() > maxBits {
			maxBits = p.BitLen()
		}
	}
	for f := start; f < uint(maxBits); {
		// Saturate at the configured capacity instead of overflowing uint when
		// a caller supplies a precision step larger than the remaining range.
		next := uint(maxBits)
		if increment < uint(maxBits)-f {
			next = f + increment
		}
		current := f
		f = next
		all, out, work, err := build(current)
		if errors.Is(err, ErrPrecision) {
			continue
		}
		if err != nil {
			return Candidate{}, err
		}
		if len(all) == 0 || len(out) == 0 {
			return Candidate{}, errors.New("empty numerical graph")
		}
		// Outputs are field values too, even when the graph builder lists only
		// intermediate wires in all. Never omit them from capacity checks.
		values := append(append([]Bound(nil), all...), out...)
		for _, v := range values {
			if v.lo == nil || v.hi == nil || v.error == nil {
				return Candidate{}, errors.New("missing numerical wire bound")
			}
		}
		accurate := true
		for _, v := range out {
			accurate = accurate && v.error.Cmp(target) <= 0
		}
		if !accurate {
			continue
		}
		for _, p := range primes {
			fits := true
			for _, v := range values {
				fits = fits && v.Fits(p, 64)
			}
			if fits {
				return Candidate{current, new(big.Int).Set(p), out, work}, nil
			}
		}
	}
	return Candidate{}, errors.New("certificate needs a larger configured field or a different public operation schedule")
}
