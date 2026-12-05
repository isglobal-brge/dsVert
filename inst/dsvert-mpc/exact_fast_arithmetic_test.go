package main

import (
	"fmt"
	"math"
	"math/big"
	"math/rand"
	"testing"
)

func exactFastMulOracle(a, b Uint128, f int) Uint128 {
	v := new(big.Int).Mul(a.ToBig(), b.ToBig())
	v.Rsh(v, uint(f))
	v.And(v, new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 127), big.NewInt(1)))
	return U128FromBig(v)
}

func exactFastDoubleOracle(r Ring127, a Uint128) float64 {
	v := a.ModPow127().ToBig()
	if v.Bit(126) != 0 {
		v.Sub(v, new(big.Int).Lsh(big.NewInt(1), 127))
	}
	f := new(big.Float).SetPrec(256).SetInt(v)
	f.SetMantExp(f, -r.FracBits)
	x, _ := f.Float64()
	return x
}

func TestExactFastArithmeticAgainstBigInt(t *testing.T) {
	rng := rand.New(rand.NewSource(20261205))
	edges := []Uint128{{}, {Lo: 1}, {Lo: math.MaxUint64}, {Hi: 1}, {Hi: 1 << 62},
		{Hi: math.MaxUint64, Lo: math.MaxUint64}, {Hi: (1 << 63) - 1, Lo: math.MaxUint64}}
	for f := 1; f < 127; f++ {
		r := NewRing127(f)
		values := append([]Uint128(nil), edges...)
		for i := 0; i < 1000; i++ {
			values = append(values, Uint128{rng.Uint64(), rng.Uint64()})
		}
		for i, a := range values {
			b := values[(i+3)%len(values)]
			if got, want := r.TruncMul(a, b), exactFastMulOracle(a, b, f); got != want {
				t.Fatalf("multiply f=%d a=%v b=%v got=%v want=%v", f, a, b, got, want)
			}
			if got, want := r.ToDouble(a), exactFastDoubleOracle(r, a); math.Float64bits(got) != math.Float64bits(want) {
				t.Fatalf("conversion f=%d a=%v got=%g want=%g", f, a, got, want)
			}
		}
	}
}

func TestExactFastDoubleHalfwayRounding(t *testing.T) {
	for _, f := range []int{1, 50, 126} {
		r := NewRing127(f)
		for shift := uint(1); shift <= 73; shift++ {
			for _, significand := range []uint64{1 << 52, (1 << 52) + 1, (1 << 53) - 1} {
				for _, increment := range []int64{-1, 0, 1} {
					base := new(big.Int).Lsh(new(big.Int).SetUint64(significand), shift)
					base.Add(base, new(big.Int).Lsh(big.NewInt(1), shift-1))
					base.Add(base, big.NewInt(increment))
					x := U128FromBig(base)
					for _, v := range []Uint128{x, r.Neg(x)} {
						if math.Float64bits(r.ToDouble(v)) != math.Float64bits(exactFastDoubleOracle(r, v)) {
							t.Fatalf("halfway rounding f=%d shift=%d increment=%d", f, shift, increment)
						}
					}
				}
			}
		}
	}
}

func exactFastDoubleBefore(r Ring127, a Uint128) float64 {
	a = a.ModPow127()
	negative := r.IsNeg(a)
	if negative {
		a = r.Neg(a)
	}
	f := new(big.Float).SetPrec(256).SetInt(a.ToBig())
	d := new(big.Float).SetPrec(256).SetInt(new(big.Int).Lsh(big.NewInt(1), uint(r.FracBits)))
	f.Quo(f, d)
	x, _ := f.Float64()
	if negative {
		return -x
	}
	return x
}

var exactFastSink Uint128
var exactFastDoubleSink float64

// Arithmetic kernel measurements are not end-to-end MPC fit measurements.
// The shape sweep keeps the same vectors and arithmetic on each revision.
func BenchmarkExactFastArithmetic(b *testing.B) {
	for _, mode := range []string{"before", "after"} {
		for _, n := range []int{1000, 10000, 100000} {
			for _, p := range []int{5, 20} {
				b.Run(fmt.Sprintf("%s/n%d_p%d", mode, n, p), func(b *testing.B) {
					r := NewRing127(50)
					multiply := r.TruncMul
					if mode == "before" {
						multiply = func(a, b Uint128) Uint128 { return exactFastMulOracle(a, b, r.FracBits) }
					}
					x := make([]Uint128, n*p)
					rng := rand.New(rand.NewSource(20261205))
					for i := range x {
						x[i] = Uint128{rng.Uint64() & ((1 << 63) - 1), rng.Uint64()}
					}
					b.ReportAllocs()
					b.ResetTimer()
					for iter := 0; iter < b.N; iter++ {
						var sum Uint128
						for i := range x {
							sum = r.Add(sum, multiply(x[i], x[(i+1)%len(x)]))
						}
						exactFastSink = sum
					}
				})
			}
		}
	}
}

func BenchmarkExactFastConversion(b *testing.B) {
	for _, mode := range []string{"before", "after"} {
		b.Run(mode, func(b *testing.B) {
			r := NewRing127(50)
			convert := r.ToDouble
			if mode == "before" {
				convert = func(a Uint128) float64 { return exactFastDoubleBefore(r, a) }
			}
			a := Uint128{Hi: 0x3fffffffffffffff, Lo: math.MaxUint64}
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				exactFastDoubleSink = convert(a)
				a.Lo++
			}
		})
	}
}
