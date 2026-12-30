package fixed

import (
	"errors"
	"math/big"
	"sync"
)

// These public numerical bounds cover only the normalized kernels of
// Aly–Smart (ACNS 2019), section 5. They do not implement secret range reduction.
// The printed P1045 table contains an error. The authors' corrected coefficient
// table is at https://github.com/KULeuven-COSIC/SCALE-MAMBA/blob/master/Compiler/mpc_math.py .
// Decimal coefficients are exact here, with their quantization charged below.
var exp2Table = []string{
	".99999999999998151058451", ".69314718056364205693851",
	".24022650683729748257646", ".0555041102193305250618",
	".0096181190501642860210497", ".0013333931011014250476911",
	".00015395144945146697380844", ".000015368748541192116946474",
	".0000012256971722926501833228", ".00000014433329807023165258784",
}
var log2Numerator = []string{"-2.05466671951", "-8.8626599391", "6.10585199015", "4.81147460989"}
var log2Denominator = []string{".353553425277", "4.54517087629", "6.42784209029", "1"}

// KernelCoefficients returns independent exact coefficients for the published
// normalized kernels. The exponential table is the authors' corrected table.
func KernelCoefficients(kind string) ([]*big.Rat, error) {
	switch kind {
	case "exp2":
		return decimals(exp2Table), nil
	case "log2-p":
		return decimals(log2Numerator), nil
	case "log2-q":
		return decimals(log2Denominator), nil
	}
	return nil, errors.New("unknown normalized kernel")
}
func LogTwo() (*big.Rat, *big.Rat) { return LogTwoPrecision(48) }

// LogTwoPrecision encloses the public conversion constant, with a tail that
// decreases as the numerical precision grows. No binary64 constants enter it.
func LogTwoPrecision(bits uint) (*big.Rat, *big.Rat) {
	if bits < 48 {
		bits = 48
	}
	return logSeries(R(1, 3), int(bits))
}

// RefinedKernel supplies public Taylor coefficients when the printed tables
// cannot meet a caller's budget. They use the same normalized Horner circuit;
// terms, coefficients and remainder are public plan data, never secret tests.
// Sources: DLMF 4.2.19 (exp) and 4.6.1 (log). The latter uses u=x-1 in [-1/2,0].
// Every remainder is an enclosure over the entire normalized interval.
func RefinedKernel(kind string, terms uint) ([]*big.Rat, *big.Rat, error) {
	if terms < 2 {
		return nil, nil, errors.New("kernel refinement needs at least two terms")
	}
	ln2, lnError := LogTwoPrecision(terms + 32)
	// Dyadic public constants keep the rational graph small. Charge this
	// rounding in addition to the series tail and runtime quantization.
	rounded := upperBound(ln2, terms+32)
	lnError = add(lnError, sub(rounded, ln2))
	ln2 = rounded
	p := make([]*big.Rat, terms+1)
	finish := func(remainder *big.Rat) ([]*big.Rat, *big.Rat, error) {
		for i, coefficient := range p {
			p[i] = upperBound(coefficient, terms+32)
			// Both normalized arguments have magnitude at most one.
			remainder = add(remainder, abs(sub(p[i], coefficient)))
		}
		return p, upperBound(remainder, terms+32), nil
	}
	switch kind {
	case "exp2":
		p[0] = R(1, 1)
		factorial := big.NewInt(1)
		for i := uint(1); i <= terms; i++ {
			p[i] = div(mul(p[i-1], ln2), R(int64(i), 1))
			factorial.Mul(factorial, new(big.Int).SetUint64(uint64(i)))
		}
		factorial.Mul(factorial, new(big.Int).SetUint64(uint64(terms+1)))
		// 0<=ln(2)*x<1, exp(1)<3; the constant error has Lipschitz bound 3.
		return finish(add(div(R(3, 1), new(big.Rat).SetInt(factorial)), mul(R(3, 1), lnError)))
	case "log2":
		p[0] = R(0, 1)
		for i := uint(1); i <= terms; i++ {
			sign := int64(1)
			if i%2 == 0 {
				sign = -1
			}
			p[i] = div(R(sign, int64(i)), ln2)
		}
		lower := sub(ln2, lnError)
		// Sum of absolute omitted terms <= 2^-terms/(terms+1).
		tail := div(ULP(terms), mul(R(int64(terms+1), 1), lower))
		// |log(x)|<=ln(2)<1 bounds conversion-constant uncertainty.
		return finish(add(tail, div(lnError, mul(lower, lower))))
	}
	return nil, nil, errors.New("unknown refined kernel")
}

func decimals(table []string) []*big.Rat {
	out := make([]*big.Rat, len(table))
	for i, v := range table {
		out[i], _ = new(big.Rat).SetString(v)
	}
	return out
}
func power(x *big.Rat, n int) *big.Rat {
	return new(big.Rat).SetFrac(new(big.Int).Exp(x.Num(), big.NewInt(int64(n)), nil), new(big.Int).Exp(x.Denom(), big.NewInt(int64(n)), nil))
}
func binomial(n, k int) *big.Rat {
	return new(big.Rat).SetInt(new(big.Int).Binomial(int64(n), int64(k)))
}

// logSeries uses log((1+z)/(1-z)) = 2 sum z^(2j+1)/(2j+1).
// The exact rational remainder bound applies to positive and negative z.
func logSeries(z *big.Rat, n int) (*big.Rat, *big.Rat) {
	sum := R(0, 1)
	for j := 0; j < n; j++ {
		sum.Add(sum, div(power(z, 2*j+1), R(int64(2*j+1), 1)))
	}
	tail := div(mul(R(2, 1), power(abs(z), 2*n+1)), mul(R(int64(2*n+1), 1), sub(R(1, 1), mul(z, z))))
	return mul(R(2, 1), sum), tail
}
func evaluate(p []*big.Rat, x *big.Rat) *big.Rat {
	y := R(0, 1)
	for i := len(p) - 1; i >= 0; i-- {
		y = add(mul(y, x), p[i])
	}
	return y
}

// substitute changes the power basis from x to lo+(hi-lo)t exactly.
func substitute(p []*big.Rat, lo, hi *big.Rat) []*big.Rat {
	out := make([]*big.Rat, len(p))
	w := sub(hi, lo)
	for j := range out {
		out[j] = R(0, 1)
		for i := j; i < len(p); i++ {
			out[j].Add(out[j], mul(mul(p[i], binomial(i, j)), power(lo, i-j)))
		}
		out[j].Mul(out[j], power(w, j))
	}
	return out
}

// Bernstein's convex-hull property bounds every point of the interval. This
// is an analytic enclosure, not agreement on a mesh of sampled function values.
func polynomialMagnitude(p []*big.Rat, lo, hi *big.Rat) *big.Rat {
	a := substitute(p, lo, hi)
	n := len(a) - 1
	bound := R(0, 1)
	for k := 0; k <= n; k++ {
		b := R(0, 1)
		for j := 0; j <= k; j++ {
			b.Add(b, mul(a[j], div(binomial(k, j), binomial(n, j))))
		}
		bound = max(bound, abs(b))
	}
	return bound
}

// NormalizedApproximationErrors proves the errors of the corrected exponential
// and printed logarithm kernels over their entire prescribed intervals. The
// Taylor series below certify the existing tables; they do not replace them.
var kernelProof struct {
	sync.Once
	exp, log *big.Rat
}

func NormalizedApproximationErrors() (expError, logError *big.Rat) {
	kernelProof.Do(func() { kernelProof.exp, kernelProof.log = proveNormalizedErrors() })
	return rat(kernelProof.exp), rat(kernelProof.log)
}

func proveNormalizedErrors() (expError, logError *big.Rat) {
	ln2, ln2Error := logSeries(R(1, 3), 48)
	ln34, ln34Error := logSeries(R(-1, 7), 48)
	printed := decimals(exp2Table)
	expDifference := make([]*big.Rat, 25)
	factorial := big.NewInt(1)
	for j := range expDifference {
		if j > 0 {
			factorial.Mul(factorial, big.NewInt(int64(j)))
		}
		term := div(power(ln2, j), new(big.Rat).SetInt(factorial))
		expDifference[j] = new(big.Rat).Neg(term)
		if j < len(printed) {
			expDifference[j].Add(expDifference[j], printed[j])
		}
	}
	// |ln2*x|<1 and exp(1)<3; Lagrange remainder <=3/25!.
	factorial.Mul(factorial, big.NewInt(25))
	expTail := add(div(R(3, 1), new(big.Rat).SetInt(factorial)), mul(R(3, 1), ln2Error))
	expError = add(polynomialMagnitude(expDifference, R(0, 1), R(1, 1)), expTail)

	// x=(3/4)(1+u), |u|<=1/3. Degree 32 for log(1+u).
	p := substitute(decimals(log2Numerator), R(3, 4), R(3, 2))
	q := substitute(decimals(log2Denominator), R(3, 4), R(3, 2))
	series := make([]*big.Rat, 33)
	series[0] = ln34
	for j := 1; j < len(series); j++ {
		sign := int64(1)
		if j%2 == 0 {
			sign = -1
		}
		series[j] = R(sign, int64(j))
	}
	difference := make([]*big.Rat, len(q)+len(series)-1)
	for i := range difference {
		difference[i] = R(0, 1)
	}
	for i := range p {
		difference[i].Add(difference[i], mul(ln2, p[i]))
	}
	for i := range q {
		for j := range series {
			difference[i+j].Sub(difference[i+j], mul(q[i], series[j]))
		}
	}
	logTail := add(ln34Error, div(power(R(1, 3), 33), R(22, 1)))
	logError = R(0, 1)
	for cell := 0; cell < 16; cell++ {
		lo, hi := R(int64(cell-8), 24), R(int64(cell-7), 24)
		xlo, xhi := mul(R(3, 4), add(R(1, 1), lo)), mul(R(3, 4), add(R(1, 1), hi))
		// Q has positive coefficients, hence its endpoint minimum is exact.
		qlo := evaluate(decimals(log2Denominator), xlo)
		qhi := evaluate(decimals(log2Denominator), xhi)
		tail := add(mul(qhi, logTail), mul(polynomialMagnitude(p, lo, hi), ln2Error))
		bound := div(add(polynomialMagnitude(difference, lo, hi), tail), mul(qlo, sub(ln2, ln2Error)))
		logError = max(logError, bound)
	}
	return
}

func hornerBound(x Bound, table []string) Bound {
	p := decimals(table)
	constant := func(c *big.Rat) Bound {
		b, _ := New(c, c, div(ULP(x.fraction), R(2, 1)), x.fraction)
		return b
	}
	y := constant(p[len(p)-1])
	for j := len(p) - 2; j >= 0; j-- {
		y, _ = Rescale(Multiply(y, x), x.fraction)
		y, _ = Add(y, constant(p[j]))
	}
	return y
}

// NormalizedExp2Bound includes coefficient quantization, every Horner product
// and truncation, input uncertainty, and the proved approximation error.
func NormalizedExp2Bound(x Bound) (Bound, error) {
	if x.lo == nil || x.lo.Sign() < 0 || x.hi.Cmp(R(1, 1)) > 0 {
		return Bound{}, errors.New("exp2 kernel requires a normalized [0,1] input")
	}
	e, _ := NormalizedApproximationErrors()
	return New(R(1, 1), R(2, 1), add(hornerBound(x, exp2Table).error, e), x.fraction)
}

// NormalizedLog2Bound charges the caller's certified reciprocal evaluation
// error separately from Q's input/evaluation error. It cannot certify a full
// log operation without the separate secret normalization and exponent steps.
func NormalizedLog2Bound(x Bound, reciprocalError *big.Rat) (Bound, error) {
	if x.lo == nil || x.lo.Cmp(R(1, 2)) < 0 || x.hi.Cmp(R(1, 1)) > 0 || reciprocalError == nil || reciprocalError.Sign() < 0 {
		return Bound{}, errors.New("log2 kernel requires a positive normalized input and reciprocal bound")
	}
	p, q := hornerBound(x, log2Numerator), hornerBound(x, log2Denominator)
	if q.lo.Cmp(q.error) <= 0 {
		return Bound{}, ErrPrecision
	}
	re := add(reciprocalError, div(q.error, mul(q.lo, sub(q.lo, q.error))))
	r, _ := New(div(R(1, 1), q.hi), div(R(1, 1), q.lo), re, x.fraction)
	y, _ := Rescale(Multiply(p, r), x.fraction)
	_, e := NormalizedApproximationErrors()
	return New(R(-1, 1), R(0, 1), add(y.error, e), x.fraction)
}
