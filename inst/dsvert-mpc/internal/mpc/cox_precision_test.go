//go:build dsvert_p5_test

package mpc

import (
	"math"
	"math/big"
	"testing"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

// A public, well-conditioned information matrix exposes the scale-dependent
// rounding budget independently of the optimizer or any reference estimate.
func TestCoxScalePrecision(t *testing.T) {
	n := 1000
	I := fixed.Matrix{{big.NewRat(80, 1), big.NewRat(20, 1)}, {big.NewRat(20, 1), big.NewRat(80, 1)}}
	inverse := fixed.Matrix{{big.NewRat(1, 75), big.NewRat(-1, 300)}, {big.NewRat(-1, 300), big.NewRat(1, 75)}}
	score := []*big.Rat{big.NewRat(1, 10000000000), big.NewRat(-1, 10000000000)}
	se := []float64{math.Sqrt(1.0 / 75), math.Sqrt(1.0 / 75)}
	for _, fraction := range []uint{coxFraction, coxPrecision(n)} {
		p := coxPlan(t, n, 1, 2, fraction)
		lo, _ := new(big.Int).SetString(p.Wires[0].Minimum, 10)
		hi := big.NewRat(int64(9*n), 1)
		// Any previous warm reciprocal has passed the plan's 1e-12 check.
		residual := new(big.Rat).Add(new(big.Rat).Sub(coxNewtonBand(1, fraction), big.NewRat(1, 1)), new(big.Rat).Mul(hi, big.NewRat(1, 1000000000000)))
		profile, err := fixed.Newton(fraction, 1, new(big.Rat).SetFrac(lo, pow2(fraction)), hi, residual)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := coxCertificateBounds(t, n, 100, p, 0, 100, I, inverse, score, big.NewRat(-600, 1), profile.Error, se)
		t.Logf("fraction=%d coefficient=%g SE=%g objective=%g", fraction, toFloat(cert.Coefficient), toFloat(cert.StandardError), toFloat(cert.Objective))
		if !cert.Complete || cert.Pass != (fraction > coxFraction) {
			t.Fatal("scale-dependent Cox precision budget", fraction, cert.Pass)
		}
	}
}
