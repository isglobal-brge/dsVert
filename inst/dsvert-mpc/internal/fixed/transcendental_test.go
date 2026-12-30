package fixed

import (
	"math/big"
	"testing"
)

func TestNormalizedApproximationProofs(t *testing.T) {
	expError, logError := NormalizedApproximationErrors()
	if expError.Cmp(R(1, 1000000000000)) >= 0 || logError.Cmp(R(1, 100000000)) >= 0 {
		t.Fatalf("whole-interval kernel errors exp=%s log=%s", expError.FloatString(20), logError.FloatString(20))
	}
	// This is an exact endpoint identity, not a sampled accuracy argument:
	// the printed P1045 constant alone misses 2^0 by more than 1e-8.
	printed, _ := new(big.Rat).SetString("1.000000077443021686")
	if sub(printed, R(1, 1)).Cmp(R(1, 100000000)) <= 0 {
		t.Fatal("printed-table discrepancy fixture")
	}
	// Raising f cannot eliminate the fixed rational kernel's approximation.
	point := R(1, 2)
	err := abs(add(div(evaluate(decimals(log2Numerator), point), evaluate(decimals(log2Denominator), point)), R(1, 1)))
	if err.Cmp(R(1, 10000000000)) <= 0 || err.Cmp(logError) > 0 {
		t.Fatal("logarithm intrinsic approximation fixture")
	}
}

func roundGrid(x *big.Rat, f uint, nearest bool) *big.Rat {
	scaled := div(x, ULP(f))
	if nearest {
		scaled.Add(scaled, R(1, 2))
	}
	q, r := new(big.Int).QuoRem(scaled.Num(), scaled.Denom(), new(big.Int))
	if r.Sign() < 0 {
		q.Sub(q, big.NewInt(1))
	}
	return mul(new(big.Rat).SetInt(q), ULP(f))
}
func quantizedHorner(x *big.Rat, f uint, table []string) *big.Rat {
	p := decimals(table)
	y := roundGrid(p[len(p)-1], f, true)
	for i := len(p) - 2; i >= 0; i-- {
		y = add(roundGrid(mul(y, x), f, false), roundGrid(p[i], f, true))
	}
	return y
}
func TestNormalizedKernelArithmeticBounds(t *testing.T) {
	for _, f := range []uint{24, 40, 64} {
		for _, x := range []*big.Rat{R(0, 1), R(1, 1)} {
			b, _ := New(x, x, R(0, 1), f)
			out, err := NormalizedExp2Bound(b)
			if err != nil {
				t.Fatal(err)
			}
			// 2^0=1 and 2^1=2, exactly.
			y := quantizedHorner(x, f, exp2Table)
			if abs(sub(y, add(x, R(1, 1)))).Cmp(out.error) > 0 {
				t.Fatal("rounded exponential escaped bound")
			}
		}
		for _, x := range []*big.Rat{R(1, 2), R(1, 1)} {
			b, _ := New(x, x, R(0, 1), f)
			out, err := NormalizedLog2Bound(b, ULP(f))
			if err != nil {
				t.Fatal(err)
			}
			p, q := quantizedHorner(x, f, log2Numerator), quantizedHorner(x, f, log2Denominator)
			reciprocal := roundGrid(div(R(1, 1), q), f, false)
			y := roundGrid(mul(p, reciprocal), f, false)
			ideal := sub(mul(R(2, 1), x), R(2, 1))
			if abs(sub(y, ideal)).Cmp(out.error) > 0 {
				t.Fatal("rounded logarithm escaped bound")
			}
		}
	}
	x, _ := New(R(1, 4), R(1, 1), R(0, 1), 40)
	if _, err := NormalizedLog2Bound(x, ULP(40)); err == nil {
		t.Fatal("unnormalized logarithm accepted")
	}
}

func TestRefinedKernelRemainders(t *testing.T) {
	for _, terms := range []uint{16, 48} {
		for _, kind := range []string{"exp2", "log2"} {
			p, remainder, err := RefinedKernel(kind, terms)
			if err != nil {
				t.Fatal(err)
			}
			for _, x := range []*big.Rat{R(0, 1), R(1, 2), R(1, 1)} {
				var want, uncertainty, argument *big.Rat
				if kind == "exp2" {
					ln2, lnError := LogTwoPrecision(128)
					z := mul(x, ln2)
					want, term := R(1, 1), R(1, 1)
					for i := 1; i <= 128; i++ {
						term = div(mul(term, z), R(int64(i), 1))
						want.Add(want, term)
					}
					uncertainty = add(mul(R(3, 1), div(mul(term, z), R(129, 1))), mul(R(3, 1), lnError))
					argument = x
					delta := abs(sub(evaluate(p, argument), want))
					if delta.Cmp(add(remainder, uncertainty)) > 0 {
						t.Fatal(kind, terms, x, "remainder missed")
					}
				} else {
					argument = div(sub(x, R(1, 1)), R(2, 1))
					value := add(argument, R(1, 1))
					natural, tail := logSeries(div(sub(value, R(1, 1)), add(value, R(1, 1))), 128)
					ln2, lnError := LogTwoPrecision(128)
					want = div(natural, ln2)
					uncertainty = add(div(tail, sub(ln2, lnError)), div(lnError, mul(sub(ln2, lnError), sub(ln2, lnError))))
					if abs(sub(evaluate(p, argument), want)).Cmp(add(remainder, uncertainty)) > 0 {
						t.Fatal(kind, terms, x, "remainder missed")
					}
				}
			}
		}
	}
}
