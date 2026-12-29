package cross

import (
	"math"
	"math/big"
	"math/rand"
	"testing"
)

func TestQuantizeBinary64(t *testing.T) {
	oracle := func(x float64, fraction int) *big.Int {
		r := new(big.Rat).SetFloat64(x)
		n := new(big.Int).Lsh(r.Num(), uint(fraction))
		sign := n.Sign()
		n.Abs(n)
		q, rem := new(big.Int), new(big.Int)
		q.QuoRem(n, r.Denom(), rem)
		if rem.Lsh(rem, 1).Cmp(r.Denom()) >= 0 {
			q.Add(q, big.NewInt(1))
		}
		if sign < 0 {
			q.Neg(q)
		}
		return q
	}
	rng := rand.New(rand.NewSource(202629))
	values := []float64{0, math.Copysign(0, -1), math.SmallestNonzeroFloat64, math.MaxFloat64, .5, -.5, 1.5, -1.5,
		math.Nextafter(.5, 0), math.Nextafter(.5, 1), math.Float64frombits(1 << 52)}
	for i := 0; i < 10000; i++ {
		x := math.Float64frombits(rng.Uint64())
		if !math.IsNaN(x) && !math.IsInf(x, 0) {
			values = append(values, x)
		}
	}
	for _, fraction := range []int{0, 1, 18, 36, 53, 100, 1024} {
		for _, x := range values {
			got, err := Quantize(x, fraction)
			if err != nil || got.Cmp(oracle(x, fraction)) != 0 {
				t.Fatalf("binary64 quantization differs at %g, fraction %d", x, fraction)
			}
		}
	}
}
