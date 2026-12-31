//go:build dsvert_p5_test

package mpc

import (
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
	"math/big"
	"testing"
)

// Analytic first and second derivatives of protected numerical expressions.
// Zero derivatives are omitted; value errors and derivative errors remain
// separate bounded graph nodes. No finite differences or private releases.
type outerJet struct {
	v int
	d []int
	h [][]int
}
type outerAlgebra struct{ fittedAlgebra }

func (a outerAlgebra) constant(v int) outerJet {
	z := outerJet{v: v, d: make([]int, a.dim), h: make([][]int, a.dim)}
	for j := range z.d {
		z.d[j] = -1
		z.h[j] = make([]int, a.dim)
		for k := range z.h[j] {
			z.h[j][k] = -1
		}
	}
	return z
}
func (a outerAlgebra) num(v int64) outerJet { return a.constant(a.number(v)) }
func (a outerAlgebra) plus(x, y outerJet) outerJet {
	z := a.constant(a.add(x.v, y.v))
	for j := range z.d {
		z.d[j] = a.sum(x.d[j], y.d[j])
		for k := 0; k <= j; k++ {
			z.h[j][k] = a.sum(x.h[j][k], y.h[j][k])
			z.h[k][j] = z.h[j][k]
		}
	}
	return z
}
func (a outerAlgebra) neg(x outerJet) outerJet {
	z := a.constant(a.g.neg(x.v))
	for j := range z.d {
		if x.d[j] >= 0 {
			z.d[j] = a.g.neg(x.d[j])
		}
		for k := 0; k <= j; k++ {
			if x.h[j][k] >= 0 {
				z.h[j][k] = a.g.neg(x.h[j][k])
			}
			z.h[k][j] = z.h[j][k]
		}
	}
	return z
}
func (a outerAlgebra) minus(x, y outerJet) outerJet { return a.plus(x, a.neg(y)) }
func (a outerAlgebra) times(x, y outerJet) outerJet {
	z := a.constant(a.mul(x.v, y.v))
	for j := range z.d {
		z.d[j] = a.sum(a.prod(x.d[j], y.v), a.prod(x.v, y.d[j]))
		for k := 0; k <= j; k++ {
			z.h[j][k] = a.sum(a.sum(a.prod(x.h[j][k], y.v), a.prod(x.v, y.h[j][k])), a.sum(a.prod(x.d[j], y.d[k]), a.prod(x.d[k], y.d[j])))
			z.h[k][j] = z.h[j][k]
		}
	}
	return z
}
func (a outerAlgebra) unary(x outerJet, v, first, second int) outerJet {
	z := a.constant(v)
	for j := range z.d {
		z.d[j] = a.prod(first, x.d[j])
		for k := 0; k <= j; k++ {
			z.h[j][k] = a.sum(a.prod(first, x.h[j][k]), a.prod(second, a.prod(x.d[j], x.d[k])))
			z.h[k][j] = z.h[j][k]
		}
	}
	return z
}
func (a outerAlgebra) inv(x outerJet) outerJet {
	lo, hi := a.g.bound(x.v).Range()
	steps := uint(12 + max(0, ceilLog2(new(big.Rat).Quo(hi, lo))))
	v := outerReciprocal(a.g, x.v, steps)
	v2 := a.mul(v, v)
	return a.unary(x, v, a.g.neg(v2), a.scale(a.mul(v2, v), big.NewRat(2, 1)))
}
func (a outerAlgebra) exp(x outerJet) outerJet {
	v := outerExp(a.t, a.g, x.v)
	return a.unary(x, v, v, v)
}
func (a outerAlgebra) log(x outerJet) outerJet {
	v := outerLog(a.t, a.g, x.v)
	lo, hi := a.g.bound(x.v).Range()
	steps := uint(12 + max(0, ceilLog2(new(big.Rat).Quo(hi, lo))))
	first := outerReciprocal(a.g, x.v, steps)
	return a.unary(x, v, first, a.g.neg(a.mul(first, first)))
}
func (a outerAlgebra) fromPublic(x mixedJet) outerJet {
	z := a.constant(outerParameter(a.g, x.v))
	for j := range z.d {
		if x.d[j].lo.Sign() != 0 || x.d[j].hi.Sign() != 0 {
			z.d[j] = outerParameter(a.g, x.d[j])
		}
		for k := 0; k <= j; k++ {
			if x.h[j][k].lo.Sign() != 0 || x.h[j][k].hi.Sign() != 0 {
				z.h[j][k] = outerParameter(a.g, x.h[j][k])
			}
			z.h[k][j] = z.h[j][k]
		}
	}
	return z
}
func (a outerAlgebra) rangeOf(x outerJet, lo, hi *big.Rat) outerJet {
	x.v = a.generalGraph.rangeOf(x.v, lo, hi)
	return x
}
func (a outerAlgebra) zeros(n, m int) [][]outerJet {
	z := make([][]outerJet, n)
	for i := range z {
		z[i] = make([]outerJet, m)
		for j := range z[i] {
			z[i][j] = a.num(0)
		}
	}
	return z
}

// A bounded atanh series for objective values. Its public term count charges
// the complete geometric tail; analytic derivatives use separate reciprocals.
func outerLog(t *testing.T, g *numericGraph, x int) int {
	a := generalGraph{g, t}
	lo, hi := g.bound(x).Range()
	if lo.Sign() <= 0 {
		t.Fatal("outer logarithm domain")
	}
	center := rat2((ceilLog2(lo) + ceilLog2(hi)) / 2)
	q := new(big.Rat)
	for _, v := range []*big.Rat{lo, hi} {
		r := new(big.Rat).Abs(new(big.Rat).Quo(new(big.Rat).Sub(v, center), new(big.Rat).Add(v, center)))
		if r.Cmp(q) > 0 {
			q.Set(r)
		}
	}
	// Outward dyadic range rounding keeps the public geometric tail cheap.
	for bits := uint(10); ; bits++ {
		scaled := new(big.Rat).Mul(q, new(big.Rat).SetInt(pow2(bits)))
		upper, remainder := new(big.Int).QuoRem(scaled.Num(), scaled.Denom(), new(big.Int))
		if remainder.Sign() > 0 {
			upper.Add(upper, big.NewInt(1))
		}
		if upper.Cmp(pow2(bits)) < 0 {
			q.SetFrac(upper, pow2(bits))
			break
		}
	}
	c := g.public(center, g.fraction)
	den := a.add(x, c)
	low, high := g.bound(den).Range()
	steps := uint(12 + max(0, ceilLog2(new(big.Rat).Quo(high, low))))
	z := a.mul(a.sub(x, c), outerReciprocal(g, den, steps))
	z = a.rangeOf(z, new(big.Rat).Neg(q), q)
	q2 := new(big.Rat).Mul(q, q)
	power := new(big.Rat).Mul(q, q2)
	terms := 1
	tail := new(big.Rat)
	for {
		tail.Quo(new(big.Rat).Mul(big.NewRat(2, 1), power), new(big.Rat).Mul(big.NewRat(int64(2*terms+1), 1), new(big.Rat).Sub(big.NewRat(1, 1), q2)))
		if tail.Cmp(fixed.ULP(80)) <= 0 {
			break
		}
		terms++
		power.Mul(power, q2)
	}
	polyBound := rat2(ceilLog2(new(big.Rat).Quo(big.NewRat(2, 1), new(big.Rat).Sub(big.NewRat(1, 1), q2))))
	z2 := a.rangeOf(a.mul(z, z), new(big.Rat), q2)
	poly := g.public(big.NewRat(2, int64(2*terms-1)), g.fraction)
	for j := terms - 2; j >= 0; j-- {
		poly = a.add(a.mul(poly, z2), g.public(big.NewRat(2, int64(2*j+1)), g.fraction))
		poly = a.rangeOf(poly, new(big.Rat), polyBound)
	}
	lc := mixedLogPoint(t, center)
	result := a.add(outerParameter(g, lc), a.mul(z, poly))
	bound := g.bound(result)
	lower, upper := bound.Range()
	enclosed, _ := fixed.New(lower, upper, laplaceGraphError(g, new(big.Rat).Add(bound.Error(), tail)), bound.Fraction())
	return g.rebound(result, enclosed)
}

// The same LDL algebra as the step-K inverse, with analytic derivatives and
// the log determinant. Public spectral bounds enclose each positive pivot.
func (a outerAlgebra) inverseValue(A [][]outerJet, lower, upper *big.Rat, logdet bool) ([][]outerJet, outerJet) {
	n := len(A)
	L, U := a.zeros(n, n), a.zeros(n, n)
	d, di := make([]outerJet, n), make([]outerJet, n)
	ld := a.num(0)
	ratio := new(big.Rat).Quo(upper, lower)
	b := big.NewRat(1, 1)
	for new(big.Rat).Mul(b, b).Cmp(ratio) < 0 {
		b.Mul(b, big.NewRat(2, 1))
	}
	neg := new(big.Rat).Neg(b)
	for i := 0; i < n; i++ {
		L[i][i] = a.num(1)
		for j := 0; j < i; j++ {
			v := A[i][j]
			for k := 0; k < j; k++ {
				v = a.minus(v, a.times(a.times(L[i][k], d[k]), L[j][k]))
			}
			L[i][j] = a.rangeOf(a.times(v, di[j]), neg, b)
		}
		v := A[i][i]
		for k := 0; k < i; k++ {
			v = a.minus(v, a.times(a.times(L[i][k], L[i][k]), d[k]))
		}
		d[i] = a.rangeOf(v, lower, upper)
		di[i] = a.inv(d[i])
		if logdet {
			ld = a.plus(ld, a.log(d[i]))
		}
	}
	for j := 0; j < n; j++ {
		for i := 0; i < n; i++ {
			v := a.num(0)
			if i == j {
				v = a.num(1)
			}
			for k := 0; k < i; k++ {
				v = a.minus(v, a.times(L[i][k], U[k][j]))
			}
			U[i][j] = a.rangeOf(v, neg, b)
		}
	}
	out := a.zeros(n, n)
	bound := new(big.Rat).Inv(lower)
	for i := range out {
		for j := 0; j <= i; j++ {
			v := a.num(0)
			for k := 0; k < n; k++ {
				v = a.plus(v, a.times(a.times(U[k][i], U[k][j]), di[k]))
			}
			out[i][j] = a.rangeOf(v, new(big.Rat).Neg(bound), bound)
			out[j][i] = out[i][j]
		}
	}
	return out, ld
}

// Differentiate the inverse identity A I = 1 and log determinant directly.
// This avoids the large dependency overestimate from differentiating LDL pivots.
func (a outerAlgebra) inverse(A [][]outerJet, lower, upper *big.Rat, logdet bool) ([][]outerJet, outerJet) {
	n := len(A)
	scalar := outerAlgebra{fittedAlgebra{a.generalGraph, 0}}
	V := scalar.zeros(n, n)
	perturbation := new(big.Rat)
	for i := range A {
		for j := range A[i] {
			e := a.g.bound(A[i][j].v).Error()
			if e.Cmp(perturbation) > 0 {
				perturbation.Set(e)
			}
		}
	}
	perturbation.Mul(perturbation, big.NewRat(int64(n), 1))
	representedLower := new(big.Rat).Sub(lower, perturbation)
	if representedLower.Sign() <= 0 {
		a.t.Fatal("matrix enclosure does not preserve its positive spectrum")
	}
	for i := range V {
		for j := range V[i] {
			node := A[max(i, j)][min(i, j)].v
			b := a.g.bound(node)
			lo, hi := b.Range()
			e := b.Error()
			rangeBound, _ := fixed.New(new(big.Rat).Sub(lo, e), new(big.Rat).Add(hi, e), new(big.Rat), b.Fraction())
			V[i][j] = scalar.constant(a.g.rebound(node, rangeBound))
		}
	}
	I, ld := scalar.inverseValue(V, representedLower, new(big.Rat).Add(upper, perturbation), logdet)
	// Resolvent identity: ||A^-1-B^-1||2 <= ||A-B||2/(l*(l-||A-B||2)).
	charge := new(big.Rat).Quo(perturbation, new(big.Rat).Mul(lower, representedLower))
	limit := new(big.Rat).Inv(lower)
	for i := range I {
		for j := range I[i] {
			b := a.g.bound(I[i][j].v)
			bound, _ := fixed.New(new(big.Rat).Neg(limit), limit, laplaceGraphError(a.g, new(big.Rat).Add(b.Error(), charge)), b.Fraction())
			I[i][j].v = a.g.rebound(I[i][j].v, bound)
		}
	}
	if logdet {
		b := a.g.bound(ld.v)
		lo, hi := b.Range()
		err := new(big.Rat).Quo(new(big.Rat).Mul(big.NewRat(int64(n), 1), perturbation), representedLower)
		bound, _ := fixed.New(lo, hi, laplaceGraphError(a.g, new(big.Rat).Add(b.Error(), err)), b.Fraction())
		ld.v = a.g.rebound(ld.v, bound)
	}
	out := a.zeros(n, n)
	log := a.constant(ld.v)
	for i := range out {
		for j := range out[i] {
			out[i][j] = a.constant(I[i][j].v)
		}
	}
	neg := func(v int) int {
		if v < 0 {
			return -1
		}
		return a.g.neg(v)
	}
	for d := 0; d < a.dim; d++ {
		for i := 0; i < n; i++ {
			for j := 0; j < n; j++ {
				v := -1
				for k := 0; k < n; k++ {
					for l := 0; l < n; l++ {
						v = a.sum(v, a.prod(a.prod(I[i][k].v, A[k][l].d[d]), I[l][j].v))
					}
				}
				out[i][j].d[d] = neg(v)
			}
		}
		if logdet {
			for i := 0; i < n; i++ {
				for j := 0; j < n; j++ {
					log.d[d] = a.sum(log.d[d], a.prod(I[i][j].v, A[j][i].d[d]))
				}
			}
		}
	}
	for d := 0; d < a.dim; d++ {
		for e := 0; e <= d; e++ {
			for i := 0; i < n; i++ {
				for j := 0; j < n; j++ {
					v := -1
					for k := 0; k < n; k++ {
						for l := 0; l < n; l++ {
							v = a.sum(v, a.prod(a.prod(I[i][k].v, A[k][l].h[d][e]), I[l][j].v))
							v = a.sum(v, a.prod(a.prod(out[i][k].d[e], A[k][l].d[d]), I[l][j].v))
							v = a.sum(v, a.prod(a.prod(I[i][k].v, A[k][l].d[d]), out[l][j].d[e]))
						}
					}
					out[i][j].h[d][e] = neg(v)
					out[i][j].h[e][d] = out[i][j].h[d][e]
				}
			}
			if logdet {
				for i := 0; i < n; i++ {
					for j := 0; j < n; j++ {
						log.h[d][e] = a.sum(log.h[d][e], a.prod(I[i][j].v, A[j][i].h[d][e]))
						log.h[d][e] = a.sum(log.h[d][e], a.prod(out[i][j].d[e], A[j][i].d[d]))
					}
				}
				log.h[e][d] = log.h[d][e]
			}
		}
	}
	return out, log
}

// Separate the represented denominator from its mathematical enclosure, then
// charge |1/x-1/y| <= |x-y|/(lower*(lower-error)). This is a numerical
// triangle inequality around the unchanged reciprocal graph.
func outerReciprocal(g *numericGraph, x int, steps uint) int {
	b := g.bound(x)
	lo, hi := b.Range()
	e := b.Error()
	representedLower := new(big.Rat).Sub(lo, e)
	if representedLower.Sign() <= 0 {
		return g.inverse(x, steps)
	}
	v, _ := fixed.New(representedLower, new(big.Rat).Add(hi, e), new(big.Rat), b.Fraction())
	y := g.inverse(g.rebound(x, v), steps)
	charge := new(big.Rat).Quo(e, new(big.Rat).Mul(lo, representedLower))
	charge.Add(charge, g.bound(y).Error())
	z, _ := fixed.New(new(big.Rat).Inv(hi), new(big.Rat).Inv(lo), laplaceGraphError(g, charge), g.fraction)
	return g.rebound(y, z)
}
