//go:build dsvert_p5_test

package mpc

import (
	"math/big"
	"testing"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

// The separable weight and its square use exact dyadic coefficients. C1 enters
// only the three information moments, five fourth moments, and fallback rows.
// This fixed synthetic compiler implements the current-weight part of step 38.
func runGEEGuard(t *testing.T, D geeData, factors [][][]*big.Int, chain *cross.SyntheticShares, bound *big.Int) map[string]any {
	t.Helper()
	owners, n := D.Owners, len(D.X)
	coeff := make([]*big.Rat, geeTerms+1)
	for i := range coeff {
		coeff[i] = new(big.Rat)
	}
	if D.Family == "poisson" {
		coeff[1].SetInt64(1)
	} else {
		for k, c := range geeCoefficients() {
			coeff[k].Mul(c, big.NewRat(int64(-k), 1))
		}
	}
	squared := make([]*big.Rat, 2*geeTerms+1)
	for i := range squared {
		squared[i] = new(big.Rat)
	}
	for i, a := range coeff {
		for j, b := range coeff {
			squared[i+j].Add(squared[i+j], new(big.Rat).Mul(a, b))
		}
	}
	exponents := [][2]int{{2, 0}, {1, 1}, {0, 2}, {4, 0}, {3, 1}, {2, 2}, {1, 3}, {0, 4}}
	terms := [][][]*big.Int{}
	rowTerms := [][][]*big.Int{}
	for k, q2 := range squared {
		q := new(big.Rat)
		if k < len(coeff) {
			q.Set(coeff[k])
		}
		if q.Sign() == 0 && q2.Sign() == 0 {
			continue
		}
		for row, x := range D.X {
			term := make([][]*big.Int, owners)
			for owner := range term {
				term[owner] = make([]*big.Int, 8)
				for j, e := range exponents {
					v := new(big.Int).Set(factors[owner][k][row])
					if owner < 2 {
						v.Mul(v, new(big.Int).Exp(big.NewInt(x[owner]), big.NewInt(int64(e[owner])), nil))
					}
					if owner == owners-1 {
						c := q2
						if j < 3 {
							c = q
						}
						v.Mul(v, roundRat(c, geeFraction))
					}
					term[owner][j] = v
				}
			}
			terms = append(terms, term)
		}
		if q.Sign() != 0 {
			term := make([][]*big.Int, owners)
			for owner := range term {
				term[owner] = make([]*big.Int, 3*n)
				for row, x := range D.X {
					for j, e := range exponents[:3] {
						v := new(big.Int).Set(factors[owner][k][row])
						if owner < 2 {
							v.Mul(v, new(big.Int).Exp(big.NewInt(x[owner]), big.NewInt(int64(e[owner])), nil))
						}
						if owner == owners-1 {
							v.Mul(v, roundRat(q, geeFraction))
						}
						term[owner][3*row+j] = v
					}
				}
			}
			rowTerms = append(rowTerms, term)
		}
	}
	v, a := chain.Convert(t, terms)
	moments := chain.DealerTotalsForTest(t, v, a, bound)
	v, a = chain.Convert(t, rowTerms)
	rows := chain.DealerTotalsForTest(t, v, a, bound)
	_, we := geeSeriesErrors(D.Family)
	// On the wider |eta|<=1/8 band, powers through 2T have magnitude <3^4.
	// Local base rounding is relative <=2u; two power roundings cost <=2Au+u^2.
	u := fixed.ULP(geeFraction)
	relative := new(big.Rat).Add(big.NewRat(1, 1), new(big.Rat).Mul(big.NewRat(2, 1), u))
	delta := new(big.Rat).Mul(big.NewRat(81, 1), new(big.Rat).Sub(geeRatPow(relative, 4*geeTerms), big.NewRat(1, 1)))
	delta.Add(delta, new(big.Rat).Mul(new(big.Rat).Mul(big.NewRat(162, 1), u), geeRatPow(relative, 2*geeTerms)))
	delta.Add(delta, new(big.Rat).Mul(u, u))
	norm := new(big.Rat)
	for _, c := range squared {
		norm.Add(norm, new(big.Rat).Abs(c))
	}
	squareError := new(big.Rat).Add(new(big.Rat).Mul(we, new(big.Rat).Add(big.NewRat(4, 1), we)), new(big.Rat).Mul(norm, delta))
	// Start-band coverage already passed; require the stronger S test again
	// at current weights before final output. No fallback decision is opened.
	return runGuardMoments(t, owners, n, moments, rows, 3*geeFraction, we, squareError, big.NewRat(1, 1), true, D.Backend)
}
