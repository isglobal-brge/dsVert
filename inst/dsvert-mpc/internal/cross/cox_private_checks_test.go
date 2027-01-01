//go:build dsvert_p5_test

package cross

import (
	"fmt"
	"math/big"
	"testing"
)

func TestCoxGapBits(t *testing.T) {
	for _, owners := range []int{2, 3} {
		t.Run(fmt.Sprint(owners), func(t *testing.T) {
			f := NewScaleFixture(t, ScalePlan{owners, 32, 32, 100000})
			r := &coxRouter{f: f}
			input := []*big.Rat{scaleRat(0), scaleRat(1), scaleRat(2), scaleRat(3), scaleRat(4), scaleRat(5)}
			a := f.Input(t, input, owners-1, scaleRat(0), scaleRat(5))
			masks := coxCountMasks(t, r, a, 4)
			weights := []*big.Rat{scaleRat(1), scaleRat(2), scaleRat(4), scaleRat(8), scaleRat(16), scaleRat(32)}
			for k, m := range masks {
				scaleAssert(t, f.Total(t, f.PublicProduct(t, m, weights)), scaleRat(1<<k))
			}
			sum := f.Constant(t, scaleRat(0), 6)
			for _, m := range masks {
				sum = f.Add(t, sum, m)
			}
			total := f.Add(t, coxSum(t, f, sum), f.Constant(t, big.NewRat(1, 2), 1))
			if coxOpenBit(t, r, coxPredicate(t, r, total, total, 32, "constant", 6)) {
				t.Fatal("above-cap predicate accepted")
			}
		})
	}
}
