//go:build dsvert_p5_test

package mpc

import (
	"fmt"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
	"math/big"
	"testing"
)

// Scalar bounded matrix algebra. Laplace and PQL derivatives are evaluated
// by their explicit analytic identities in the corresponding fit compilers.
type outerValue struct{ v int }
type outerAlgebra struct{ generalGraph }

func (a outerAlgebra) constant(v int) outerValue        { return outerValue{v} }
func (a outerAlgebra) num(v int64) outerValue           { return a.constant(a.number(v)) }
func (a outerAlgebra) plus(x, y outerValue) outerValue  { return a.constant(a.add(x.v, y.v)) }
func (a outerAlgebra) minus(x, y outerValue) outerValue { return a.constant(a.sub(x.v, y.v)) }
func (a outerAlgebra) times(x, y outerValue) outerValue { return a.constant(a.mul(x.v, y.v)) }
func (a outerAlgebra) inv(x outerValue) outerValue      { return a.constant(outerReciprocal(a.g, x.v)) }
func (a outerAlgebra) log(x outerValue) outerValue      { return a.constant(outerLog(a.t, a.g, x.v)) }
func (a outerAlgebra) rangeOf(x outerValue, lo, hi *big.Rat) outerValue {
	return a.constant(a.generalGraph.rangeOf(x.v, lo, hi))
}
func (a outerAlgebra) zeros(n, m int) [][]outerValue {
	z := make([][]outerValue, n)
	for i := range z {
		z[i] = make([]outerValue, m)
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
	z := a.mul(a.sub(x, c), outerReciprocal(g, den))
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
	coefficients := make([]*big.Rat, terms)
	for j := range coefficients {
		coefficients[j] = big.NewRat(2, int64(2*j+1))
	}
	poly := a.rangeOf(laplacePolynomial(g, z2, coefficients), new(big.Rat), polyBound)
	lc := mixedLogPoint(t, center)
	result := a.add(outerParameter(g, lc), a.mul(z, poly))
	bound := g.bound(result)
	lower, upper := bound.Range()
	enclosed, _ := fixed.New(lower, upper, laplaceGraphError(g, new(big.Rat).Add(bound.Error(), tail)), bound.Fraction())
	return g.rebound(result, enclosed)
}

// The step-K LDL algebra, with an optional log determinant. Public spectral bounds enclose each positive pivot.
func (a outerAlgebra) inverseValue(A [][]outerValue, lower, upper *big.Rat, logdet bool) ([][]outerValue, outerValue) {
	n := len(A)
	if n == 2 && !logdet {
		determinant := a.generalGraph.dot([]int{A[0][0].v, A[1][0].v}, []int{A[1][1].v, a.g.neg(A[1][0].v)})
		det := a.rangeOf(a.constant(determinant), new(big.Rat).Mul(lower, lower), new(big.Rat).Mul(upper, upper))
		di := a.inv(det)
		out := a.zeros(2, 2)
		limit := new(big.Rat).Inv(lower)
		negative := new(big.Rat).Neg(limit)
		out[0][0] = a.rangeOf(a.times(A[1][1], di), negative, limit)
		out[1][1] = a.rangeOf(a.times(A[0][0], di), negative, limit)
		out[1][0] = a.rangeOf(a.times(a.constant(a.g.neg(A[1][0].v)), di), negative, limit)
		out[0][1] = out[1][0]
		return out, a.num(0)
	}
	L, U := a.zeros(n, n), a.zeros(n, n)
	d, di := make([]outerValue, n), make([]outerValue, n)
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

// Enclose matrix input error with the resolvent identity before evaluating LDL.
func (a outerAlgebra) inverse(A [][]outerValue, lower, upper *big.Rat, logdet bool) ([][]outerValue, outerValue) {
	n := len(A)
	scalar := a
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
	return I, ld
}

// Separate the represented denominator from its mathematical enclosure, then
// charge |1/x-1/y| <= |x-y|/(lower*(lower-error)). This is a numerical
// triangle inequality around the unchanged reciprocal graph.
func outerReciprocal(g *numericGraph, x int) int {
	b := g.bound(x)
	lo, hi := b.Range()
	e := b.Error()
	lower, upper := new(big.Rat).Sub(lo, e), new(big.Rat).Add(hi, e)
	if lower.Sign() <= 0 {
		g.err = fmt.Errorf("reciprocal enclosure reaches zero")
		return x
	}
	seed := rat2(-ceilLog2(upper))
	residual := new(big.Rat).Sub(big.NewRat(1, 1), new(big.Rat).Mul(lower, seed))
	// Use the existing public bounded scheduler near its rounding floor.
	// The returned error, including the remaining residual, is charged below.
	target := new(big.Rat).Add(new(big.Rat).Quo(big.NewRat(2, 1), lower), big.NewRat(1, 1))
	target.Mul(target, new(big.Rat).Quo(upper, lower))
	target.Mul(target, new(big.Rat).Mul(big.NewRat(4, 1), fixed.ULP(g.fraction)))
	profile, err := fixed.NewtonSchedule(g.fraction, lower, upper, residual, target)
	if err != nil {
		g.err = err
		return x
	}
	represented, _ := fixed.New(lower, upper, new(big.Rat), b.Fraction())
	denominator := g.rebound(x, represented)
	y := g.public(seed, g.fraction)
	intermediate := exactBound(new(big.Rat).Neg(profile.MaxY), profile.MaxY, g.fraction)
	for j := uint(0); j < profile.Steps; j++ {
		product := g.product(denominator, y)
		y = g.product(y, g.sub(g.public(big.NewRat(2, 1), g.fraction), product))
		y = g.rebound(y, intermediate)
	}
	charge := new(big.Rat).Quo(e, new(big.Rat).Mul(lo, lower))
	charge.Add(charge, profile.Error)
	enclosed, _ := fixed.New(new(big.Rat).Inv(hi), new(big.Rat).Inv(lo), laplaceGraphError(g, charge), g.fraction)
	return g.rebound(y, enclosed)
}
