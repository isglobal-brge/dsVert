//go:build dsvert_p5_test

package mpc

import (
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
	"math"
	"math/big"
	"testing"
)

// Local exponential of an exact dyadic predictor. Taylor is evaluated with
// bounded-size dyadics at f+64 bits. Since |x|<=1/2, each rounded term has
// error <=2 ulp(f+64); summing 160 terms costs <=320 ulps. The integral
// remainder is <=3/(2^161 161!). This avoids growing rational denominators.
func generalLocalExp(t *testing.T, x *big.Rat, f uint) *big.Int {
	if new(big.Rat).Abs(x).Cmp(big.NewRat(1, 2)) > 0 {
		t.Fatal("general local predictor band")
	}
	term, sum := big.NewRat(1, 1), big.NewRat(1, 1)
	work := f + 64
	factorial := big.NewInt(1)
	for i := 1; i <= 160; i++ {
		term.Mul(term, x)
		term.Quo(term, big.NewRat(int64(i), 1))
		term.SetFrac(roundRat(term, work), pow2(work))
		sum.Add(sum, term)
		factorial.Mul(factorial, big.NewInt(int64(i)))
	}
	factorial.Mul(factorial, big.NewInt(161))
	error := new(big.Rat).SetFrac(big.NewInt(3), new(big.Int).Mul(pow2(161), factorial))
	error.Add(error, new(big.Rat).Mul(big.NewRat(320, 1), fixed.ULP(work)))
	q := roundRat(sum, f)
	error.Add(error, new(big.Rat).Abs(new(big.Rat).Sub(sum, new(big.Rat).SetFrac(q, pow2(f)))))
	if error.Cmp(fixed.ULP(f)) > 0 {
		t.Fatal("local exponential needs more terms")
	}
	return q
}

// Whole-fit certificate for a sum of categorical log likelihoods with
// |x_j|<=1. Third derivatives are central moments bounded by 8n per entry.
func generalLikelihoodResult(t *testing.T, beta []*big.Rat, g *numericGraph, out []int, v []*big.Rat, n int) map[string]any {
	q := len(beta)
	info := make(fixed.Matrix, q)
	for j := range info {
		info[j] = v[q+j*q : q+(j+1)*q]
	}
	inverse := multiInverse(info)
	matrixError, scoreError := new(big.Rat), new(big.Rat)
	for j := 0; j < q; j++ {
		row := new(big.Rat)
		for k := 0; k < q; k++ {
			row.Add(row, g.bound(out[q+j*q+k]).Error())
		}
		if row.Cmp(matrixError) > 0 {
			matrixError.Set(row)
		}
		if g.bound(out[j]).Error().Cmp(scoreError) > 0 {
			scoreError.Set(g.bound(out[j]).Error())
		}
	}
	radius := big.NewRat(1, 10000000000000000)
	root, e := fixed.NonlinearCertificate(info, inverse, v[:q], matrixError, scoreError, new(big.Rat).Mul(big.NewRat(int64(8*n*q*q), 1), radius), radius)
	if e != nil {
		t.Fatal(e)
	}
	objective := v[len(v)-1]
	oe, e := fixed.NonlinearObjectiveError(v[:q], new(big.Rat).Mul(big.NewRat(int64(q), 1), scoreError), big.NewRat(int64(4*n*q*q), 1), root.Coefficient, g.bound(out[len(out)-1]).Error())
	if e != nil {
		t.Fatal(e)
	}
	coeff, se := make([]float64, q), make([]float64, q)
	ce, see := new(big.Rat).Set(root.Coefficient), new(big.Rat).Set(root.StandardError)
	for j := range coeff {
		coeff[j] = toFloat(beta[j])
		ce.Add(ce, new(big.Rat).Abs(new(big.Rat).Sub(beta[j], new(big.Rat).SetFloat64(coeff[j]))))
		se[j] = math.Sqrt(toFloat(inverse[j][j]))
		z := new(big.Rat).SetFloat64(se[j])
		see.Add(see, new(big.Rat).Quo(new(big.Rat).Abs(new(big.Rat).Sub(new(big.Rat).Mul(z, z), inverse[j][j])), z))
	}
	ll := toFloat(objective)
	oe.Add(oe, new(big.Rat).Abs(new(big.Rat).Sub(objective, new(big.Rat).SetFloat64(ll))))
	components := map[string]fixed.ErrorComponent{}
	for _, name := range []string{"input-quantization", "local-factor-evaluation", "chain-reduction", "mpc-arithmetic", "approximation", "release-conversion"} {
		components[name] = fixed.ErrorComponent{Coefficient: new(big.Rat), StandardError: new(big.Rat), Objective: new(big.Rat)}
	}
	components["solver-conditioning"] = fixed.ErrorComponent{Coefficient: ce, StandardError: see, Objective: oe}
	cert, e := fixed.Assemble(components, new(big.Rat).Abs(objective))
	if e != nil || !cert.Complete || !cert.Pass {
		t.Fatal("general multinomial certificate", e, cert)
	}
	return map[string]any{"coefficients": coeff, "se": se, "loglik": ll, "certificate": cert, "root_certificate": root, "whole_fit_certificate": true, "production_release": false}
}

// Only the final aggregate likelihood uses this log. The 2^-160 atanh tail
// is explicit, independent of fitted rows, and charged in its graph bound.
func generalLog(t *testing.T, g *numericGraph, x int) int {
	a := generalGraph{g, t}
	lo, hi := g.bound(x).Range()
	center := new(big.Rat).Quo(new(big.Rat).Add(lo, hi), big.NewRat(2, 1))
	c := g.public(center, g.fraction)
	z := a.mul(a.sub(x, c), g.inverse(a.add(x, c), 10))
	q := new(big.Rat).Quo(new(big.Rat).Sub(center, lo), new(big.Rat).Add(center, lo))
	z = a.rangeOf(z, new(big.Rat).Neg(q), q)
	degree := 16
	tail := func(k int) *big.Rat {
		return new(big.Rat).Quo(new(big.Rat).Mul(big.NewRat(2, 1), geeRatPow(q, 2*k+1)), new(big.Rat).Mul(big.NewRat(int64(2*k+1), 1), new(big.Rat).Sub(big.NewRat(1, 1), new(big.Rat).Mul(q, q))))
	}
	for tail(degree).Cmp(fixed.ULP(160)) > 0 {
		degree++
	}
	coefficients := make([]*big.Rat, degree)
	for j := range coefficients {
		coefficients[j] = big.NewRat(2, int64(2*j+1))
	}
	lc := mixedLogPoint(t, center)
	v := a.add(pqlParameter(g, lc), a.mul(z, laplacePolynomial(g, a.mul(z, z), coefficients)))
	l, h := g.bound(v).Range()
	b, e := fixed.New(l, h, new(big.Rat).Add(g.bound(v).Error(), tail(degree)), g.fraction)
	if e != nil {
		t.Fatal(e)
	}
	return g.rebound(v, b)
}
