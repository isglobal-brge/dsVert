//go:build dsvert_p5_test

package cross

import (
	"math/big"
	"testing"
)

// Functional arithmetic only, using synthetic shares already known to this
// test. Check every slot rather than allowing errors to cancel in a total.
func TestUnitFoldedSlots(t *testing.T) {
	for _, owners := range []int{2, 3} {
		f := NewScaleFixture(t, ScalePlan{owners, 138, 81, 1 << 35})
		n := f.he.Profile.Params[0].N()
		x, y := make([]*big.Rat, n+3), make([]*big.Rat, n+3)
		for i := range x {
			x[i] = big.NewRat(int64(i%13-6), 8)
			y[i] = big.NewRat(int64(i%17-8), 16)
		}
		a := f.Input(t, x, 0, scaleRat(-1), scaleRat(1))
		b := f.Input(t, y, owners-1, scaleRat(-1), scaleRat(1))
		before := f.he.Cost
		v := f.Mul(t, a, b)
		if got, want := f.he.Cost.Returns-before.Returns, 2*len(f.he.lanes)*owners*(owners-1)/2; got != want {
			t.Fatalf("folded returns: %d != %d", got, want)
		}
		for i := range x {
			sum := new(big.Int)
			for _, row := range v.shares {
				sum.Add(sum, row[i])
			}
			sum.Mod(sum, f.he.P)
			if sum.Cmp(new(big.Int).Rsh(new(big.Int).Set(f.he.P), 1)) > 0 {
				sum.Sub(sum, f.he.P)
			}
			scaleAssert(t, ScaleTotal{new(big.Rat).SetFrac(sum, scalePow(f.Plan.Fraction)), v.bound.Error()}, srmul(x[i], y[i]))
		}
		t.Logf("owners=%d lanes=%d product_bytes=%d slots=%d", owners, len(f.he.lanes), f.he.Cost.Bytes-before.Bytes, len(x))
	}
}
