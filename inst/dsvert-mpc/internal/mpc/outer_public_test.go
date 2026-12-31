//go:build dsvert_p5_test

package mpc

import (
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
	"math/big"
	"testing"
)

// Exact rational interval jets for the small public covariance blocks. Unlike
// the historical Gaussian moment helper, these do not round to 192 bits before
// entering a higher-precision protected conditional-mode computation.
type outerPublic struct{ mixedJet }

func outerPublicNumber(v pqlInterval, dim int) outerPublic { return outerPublic{mixedConstant(v, dim)} }
func (x outerPublic) add(y outerPublic) outerPublic {
	z := outerPublicNumber(x.v.add(y.v), len(x.d))
	for j := range z.d {
		z.d[j] = x.d[j].add(y.d[j])
		for k := range z.d {
			z.h[j][k] = x.h[j][k].add(y.h[j][k])
		}
	}
	return z
}
func (x outerPublic) neg() outerPublic {
	z := outerPublicNumber(x.v.neg(), len(x.d))
	for j := range z.d {
		z.d[j] = x.d[j].neg()
		for k := range z.d {
			z.h[j][k] = x.h[j][k].neg()
		}
	}
	return z
}
func (x outerPublic) sub(y outerPublic) outerPublic { return x.add(y.neg()) }
func (x outerPublic) mul(y outerPublic) outerPublic {
	z := outerPublicNumber(x.v.mul(y.v), len(x.d))
	for j := range z.d {
		z.d[j] = x.d[j].mul(y.v).add(x.v.mul(y.d[j]))
		for k := range z.d {
			z.h[j][k] = x.h[j][k].mul(y.v).add(x.v.mul(y.h[j][k])).add(x.d[j].mul(y.d[k])).add(x.d[k].mul(y.d[j]))
		}
	}
	return z
}
func (x outerPublic) unary(v, first, second pqlInterval) outerPublic {
	z := outerPublicNumber(v, len(x.d))
	for j := range z.d {
		z.d[j] = first.mul(x.d[j])
		for k := range z.d {
			z.h[j][k] = first.mul(x.h[j][k]).add(second.mul(x.d[j]).mul(x.d[k]))
		}
	}
	return z
}
func (x outerPublic) inv(t *testing.T) outerPublic {
	v := pqlPoint(big.NewRat(1, 1)).div(t, x.v)
	v2 := v.mul(v)
	return x.unary(v, v2.neg(), v2.mul(v).mul(pqlPoint(big.NewRat(2, 1))))
}
func (x outerPublic) log(t *testing.T) outerPublic {
	lo, hi := mixedLogPoint(t, x.v.lo), mixedLogPoint(t, x.v.hi)
	first := pqlPoint(big.NewRat(1, 1)).div(t, x.v)
	return x.unary(pqlInterval{lo.lo, hi.hi}, first, first.mul(first).neg())
}
func outerCenter(x pqlInterval, f uint) *big.Rat {
	v := new(big.Rat).Quo(new(big.Rat).Add(x.lo, x.hi), big.NewRat(2, 1))
	return new(big.Rat).SetFrac(roundRat(v, f), pow2(f))
}
func outerParameter(g *numericGraph, x pqlInterval) int {
	center := outerCenter(x, g.fraction)
	v := g.public(center, g.fraction)
	e := outerErrorAt(x, center)
	if e.Sign() == 0 && g.bound(v).Error().Sign() == 0 {
		return v
	}
	b, _ := fixed.New(center, center, laplaceGraphError(g, new(big.Rat).Add(e, g.bound(v).Error())), g.fraction)
	return g.rebound(v, b)
}
func (m outerMixed) precision(t *testing.T, theta []pqlInterval, dim int) (mixedMatrix, mixedJet) {
	pars := make([]outerPublic, len(theta))
	for j, v := range theta {
		pars[j] = outerPublicNumber(v, dim)
		if dim > 0 {
			pars[j].d[dim-len(theta)+j] = pqlPoint(big.NewRat(1, 1))
		}
	}
	P := mixedZeros(m.q, m.q, dim)
	logG := outerPublicNumber(pqlPoint(new(big.Rat)), dim)
	if m.d.Structure == "slope" {
		for _, sign := range []int64{-1, 1} {
			a, b, c := theta[0], theta[1], theta[2]
			offset := big.NewRat(-1, 64)
			if sign < 0 {
				a, b, c = a.neg(), b.neg(), c.neg()
				offset = big.NewRat(1, 2)
			}
			a = a.add(pqlPoint(offset))
			b = b.add(pqlPoint(offset))
			if a.lo.Sign() <= 0 || b.lo.Sign() <= 0 || a.mul(b).sub(c.mul(c)).lo.Sign() <= 0 {
				t.Fatal("outer covariance box")
			}
		}
		det := pars[0].mul(pars[1]).sub(pars[2].mul(pars[2]))
		inv := det.inv(t)
		a, b, c := pars[1].mul(inv), pars[0].mul(inv), pars[2].neg().mul(inv)
		for j := 0; j < m.q; j += 2 {
			P[j][j], P[j+1][j+1] = a.mixedJet, b.mixedJet
			P[j][j+1], P[j+1][j] = c.mixedJet, c.mixedJet
		}
		logG = det.log(t).mul(outerPublicNumber(pqlPoint(big.NewRat(int64(m.na), 1)), dim))
	} else {
		for j := 0; j < m.q; j++ {
			index := 0
			if j >= m.na {
				index = 1
			}
			if theta[index].lo.Cmp(big.NewRat(1, 64)) <= 0 || theta[index].hi.Cmp(big.NewRat(1, 2)) >= 0 {
				t.Fatal("outer covariance box")
			}
			P[j][j] = pars[index].inv(t).mixedJet
			logG = logG.add(pars[index].log(t))
		}
	}
	return P, logG.mixedJet
}

func outerPublicAround(x, center mixedJet, fraction uint) mixedJet {
	fraction = max(fraction, 640)
	z := mixedConstant(pqlAround(outerCenter(center.v, fraction), outerErrorAt(x.v, outerCenter(center.v, fraction))), len(x.d))
	for j := range z.d {
		z.d[j] = pqlAround(outerCenter(center.d[j], fraction), outerErrorAt(x.d[j], outerCenter(center.d[j], fraction)))
		for k := range z.d {
			z.h[j][k] = pqlAround(outerCenter(center.h[j][k], fraction), outerErrorAt(x.h[j][k], outerCenter(center.h[j][k], fraction)))
		}
	}
	return z
}

func outerErrorAt(v pqlInterval, center *big.Rat) *big.Rat {
	lo := new(big.Rat).Abs(new(big.Rat).Sub(center, v.lo))
	hi := new(big.Rat).Abs(new(big.Rat).Sub(v.hi, center))
	if hi.Cmp(lo) > 0 {
		return hi
	}
	return lo
}
