//go:build dsvert_p5_test

package cross

import (
	"encoding/json"
	"math/big"
	"testing"
)

func TestScaleBudget(t *testing.T) {
	for _, tc := range []struct {
		p    ScalePlan
		want uint
	}{{ScalePlan{2, 48, 30, 100000000}, 194}, {ScalePlan{3, 48, 30, 100000000}, 192}} {
		got, e := tc.p.RequiredBits()
		if e != nil || got != tc.want {
			t.Fatal(got, e)
		}
	}
	for _, p := range []ScalePlan{{}, {1, 48, 30, 1}, {4, 48, 30, 1}, {2, 48, 30, 0}} {
		if _, e := p.RequiredBits(); e == nil {
			t.Fatal("invalid plan accepted")
		}
	}
}
func scaleAssert(t *testing.T, v ScaleTotal, want *big.Rat) {
	t.Helper()
	if new(big.Rat).Abs(new(big.Rat).Sub(v.Value, want)).Cmp(v.Error) > 0 {
		t.Fatalf("total escaped certificate: got %s want %s error %s", v.Value, want, v.Error)
	}
}
func TestScaleProducts(t *testing.T) {
	for _, owners := range []int{2, 3} {
		t.Run(big.NewInt(int64(owners)).String(), func(t *testing.T) {
			f := NewScaleFixture(t, ScalePlan{owners, 48, 30, 100000})
			a := []*big.Rat{big.NewRat(-3, 7), big.NewRat(5, 9), scaleRat(0), scaleRat(1)}
			b := []*big.Rat{scaleRat(2), big.NewRat(-7, 8), scaleRat(1), big.NewRat(3, 5)}
			x := f.Input(t, a, 0, scaleRat(-1), scaleRat(1))
			y := f.Input(t, b, owners-1, scaleRat(-1), scaleRat(2))
			product := f.Mul(t, x, y)
			want := new(big.Rat)
			for i := range a {
				want.Add(want, new(big.Rat).Mul(a[i], b[i]))
			}
			scaleAssert(t, f.Total(t, product), want)
			scaleAssert(t, f.Total(t, f.TimesOwner(t, x, b, owners-1, scaleRat(-1), scaleRat(2))), want)
			if _, e := json.Marshal(product); e == nil {
				t.Fatal("slots serialized")
			}
			groups := f.Group(t, product, []int{0, 1, 0, 1}, 2)
			scaleAssert(t, f.Total(t, groups), want)
			if f.Plan.Owners == 3 && f.he.Cost.Rounds < 5 {
				t.Fatal("missing J3 traffic")
			}
		})
	}
}
func TestScaleNewton(t *testing.T) {
	for _, owners := range []int{2, 3} {
		f := NewScaleFixture(t, ScalePlan{owners, 64, 30, 100000})
		x := []*big.Rat{scaleRat(1), scaleRat(7), scaleRat(445)}
		d := f.Input(t, x, owners-1, scaleRat(1), scaleRat(446))
		w, steps := f.Reciprocal(t, d, scaleRat(1), scaleRat(446), big.NewRat(1, 1000000000000))
		want := new(big.Rat)
		for _, v := range x {
			want.Add(want, new(big.Rat).Inv(v))
		}
		scaleAssert(t, f.Total(t, w), want)
		if steps < 10 || steps > 20 {
			t.Fatal("public Newton schedule", steps)
		}
	}
}
