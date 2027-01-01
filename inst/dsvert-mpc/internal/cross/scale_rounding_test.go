//go:build dsvert_p5_test

package cross

import (
	"math/big"
	"testing"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

// Retain the former rational arithmetic as a bit-for-bit compatibility oracle.
// These checks include signed half-ulp ties and non-dyadic Taylor arguments.
func scaleRationalRound(v *big.Rat, fraction uint) *big.Int {
	a := new(big.Rat).Mul(v, new(big.Rat).SetInt(scalePow(fraction)))
	sign := a.Sign()
	a.Abs(a).Add(a, big.NewRat(1, 2))
	q := new(big.Int).Quo(a.Num(), a.Denom())
	if sign < 0 {
		q.Neg(q)
	}
	return q
}
func TestScaleIntegerRounding(t *testing.T) {
	for _, fraction := range []uint{0, 1, 7, 48, 109, 141, 200} {
		for i := int64(-31); i <= 31; i++ {
			for _, denominator := range []*big.Int{big.NewInt(1), big.NewInt(3), big.NewInt(7), scalePow(fraction + 1)} {
				v := new(big.Rat).SetFrac(big.NewInt(i), denominator)
				before := new(big.Rat).Set(v)
				if scaleRound(v, fraction).Cmp(scaleRationalRound(v, fraction)) != 0 || v.Cmp(before) != 0 {
					t.Fatal("integer rounding changed the signed rational codec")
				}
			}
		}
	}
}
func TestScaleIntegerTaylor(t *testing.T) {
	for _, fraction := range []uint{48, 109, 141} {
		for _, x := range []*big.Rat{scaleRat(-1), big.NewRat(-1, 2), big.NewRat(-1, 7), scaleRat(0), big.NewRat(1, 10), big.NewRat(1, 2), scaleRat(1), big.NewRat(5, 4)} {
			box := 1
			if x.Cmp(scaleRat(1)) > 0 {
				box = 2
			}
			upper := new(big.Int).Exp(big.NewInt(3), big.NewInt(int64(box)), nil)
			bound, terms := scaleRat(1), 0
			for {
				terms++
				bound.Mul(bound, big.NewRat(int64(box), int64(terms)))
				if new(big.Rat).Mul(new(big.Rat).SetInt(upper), bound).Cmp(fixed.ULP(fraction+4)) < 0 {
					break
				}
			}
			work := fraction + 32 + uint(2*box)
			term, sum := scaleRat(1), scaleRat(1)
			for i := 1; i < terms; i++ {
				term.Mul(term, x).Quo(term, scaleRat(int64(i)))
				term.SetFrac(scaleRationalRound(term, work), scalePow(work))
				sum.Add(sum, term)
			}
			want := new(big.Rat).SetFrac(scaleRationalRound(sum, fraction), scalePow(fraction))
			if scaleExpLocal(t, x, box, fraction).Cmp(want) != 0 {
				t.Fatal("integer Taylor recurrence changed a rounded result")
			}
		}
	}
}
