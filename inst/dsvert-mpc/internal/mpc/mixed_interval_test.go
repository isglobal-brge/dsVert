//go:build dsvert_p5_test

package mpc

// Outward interval automatic differentiation for public Gaussian moments.
// This code never receives nonlinear group values or private model matrices.
import (
	"math/big"
	"sync"
	"testing"
)

var mixedLogTwo struct {
	sync.Once
	v pqlInterval
}

// For |z|<=1/3, log((1+z)/(1-z)) is twice the odd atanh series.
// Dyadic outward compression prevents denominator growth at general inputs.
func mixedAtanh(t *testing.T, z pqlInterval) pqlInterval {
	q := big.NewRat(1, 3)
	if z.lo.Cmp(new(big.Rat).Neg(q)) < 0 || z.hi.Cmp(q) > 0 {
		t.Fatal("Gaussian log series range")
	}
	z2 := mixedMul(z, z)
	term, sum := z, pqlPoint(new(big.Rat))
	for j := 0; j < 96; j++ {
		sum = mixedAdd(sum, mixedMul(term, pqlPoint(big.NewRat(2, int64(2*j+1)))))
		term = mixedMul(term, z2)
	}
	tail := new(big.Rat).Quo(new(big.Rat).Mul(big.NewRat(2, 1), geeRatPow(q, 193)), new(big.Rat).Mul(big.NewRat(193, 1), big.NewRat(8, 9)))
	return mixedRound(pqlInterval{new(big.Rat).Sub(sum.lo, tail), new(big.Rat).Add(sum.hi, tail)})
}
func mixedLogPoint(t *testing.T, x *big.Rat) pqlInterval {
	if x.Sign() <= 0 {
		t.Fatal("Gaussian log input")
	}
	exponent := ceilLog2(x)
	v := new(big.Rat).Mul(x, rat2(-exponent))
	z := new(big.Rat).Quo(new(big.Rat).Sub(v, big.NewRat(1, 1)), new(big.Rat).Add(v, big.NewRat(1, 1)))
	mixedLogTwo.Do(func() { mixedLogTwo.v = mixedAtanh(t, pqlPoint(big.NewRat(1, 3))) })
	return mixedAdd(mixedAtanh(t, pqlPoint(z)), mixedMul(pqlPoint(big.NewRat(int64(exponent), 1)), mixedLogTwo.v))
}

// Compress after each operation, outwards, to avoid growing rational
// denominators. All differentiation is analytic, including solves and logs.
func mixedRound(a pqlInterval) pqlInterval {
	c := a.center()
	return pqlAround(c, a.errorAt(c))
}
func mixedAdd(a, b pqlInterval) pqlInterval { return mixedRound(a.add(b)) }
func mixedMul(a, b pqlInterval) pqlInterval { return mixedRound(a.mul(b)) }
func mixedDiv(t *testing.T, a, b pqlInterval) pqlInterval {
	return mixedRound(a.div(t, b))
}

type mixedJet struct {
	v pqlInterval
	d []pqlInterval
	h [][]pqlInterval
}

func mixedConstant(x pqlInterval, dimension int) mixedJet {
	z := mixedJet{v: x, d: make([]pqlInterval, dimension), h: make([][]pqlInterval, dimension)}
	for i := range z.d {
		z.d[i] = pqlPoint(new(big.Rat))
		z.h[i] = make([]pqlInterval, dimension)
		for j := range z.h[i] {
			z.h[i][j] = pqlPoint(new(big.Rat))
		}
	}
	return z
}
func mixedNumber(x int64, dimension int) mixedJet {
	return mixedConstant(pqlPoint(big.NewRat(x, 1)), dimension)
}
func (a mixedJet) add(b mixedJet) mixedJet {
	z := mixedConstant(mixedAdd(a.v, b.v), len(a.d))
	for i := range a.d {
		z.d[i] = mixedAdd(a.d[i], b.d[i])
		for j := range a.d {
			z.h[i][j] = mixedAdd(a.h[i][j], b.h[i][j])
		}
	}
	return z
}
func (a mixedJet) neg() mixedJet {
	z := mixedConstant(a.v.neg(), len(a.d))
	for i := range a.d {
		z.d[i] = a.d[i].neg()
		for j := range a.d {
			z.h[i][j] = a.h[i][j].neg()
		}
	}
	return z
}
func (a mixedJet) sub(b mixedJet) mixedJet { return a.add(b.neg()) }
func (a mixedJet) mul(b mixedJet) mixedJet {
	z := mixedConstant(mixedMul(a.v, b.v), len(a.d))
	for i := range a.d {
		z.d[i] = mixedAdd(mixedMul(a.d[i], b.v), mixedMul(a.v, b.d[i]))
		for j := range a.d {
			z.h[i][j] = mixedAdd(mixedAdd(mixedMul(a.h[i][j], b.v), mixedMul(a.v, b.h[i][j])),
				mixedAdd(mixedMul(a.d[i], b.d[j]), mixedMul(a.d[j], b.d[i])))
		}
	}
	return z
}
func (a mixedJet) unary(v, first, second pqlInterval) mixedJet {
	z := mixedConstant(v, len(a.d))
	for i := range a.d {
		z.d[i] = mixedMul(first, a.d[i])
		for j := range a.d {
			z.h[i][j] = mixedAdd(mixedMul(first, a.h[i][j]), mixedMul(second, mixedMul(a.d[i], a.d[j])))
		}
	}
	return z
}
func (a mixedJet) inv(t *testing.T) mixedJet {
	one := pqlPoint(big.NewRat(1, 1))
	v := mixedDiv(t, one, a.v)
	v2 := mixedMul(v, v)
	return a.unary(v, v2.neg(), mixedMul(pqlPoint(big.NewRat(2, 1)), mixedMul(v2, v)))
}
func (a mixedJet) log(t *testing.T) mixedJet {
	if a.v.lo.Sign() <= 0 {
		t.Fatal("Gaussian log interval reaches zero")
	}
	l := mixedLogPoint(t, a.v.lo)
	h := mixedLogPoint(t, a.v.hi)
	v := mixedRound(pqlInterval{l.lo, h.hi})
	first := mixedDiv(t, pqlPoint(big.NewRat(1, 1)), a.v)
	return a.unary(v, first, mixedMul(first, first).neg())
}

type mixedMatrix [][]mixedJet

func mixedZeros(n, m, dim int) mixedMatrix {
	a := make(mixedMatrix, n)
	for i := range a {
		a[i] = make([]mixedJet, m)
		for j := range a[i] {
			a[i][j] = mixedNumber(0, dim)
		}
	}
	return a
}
func mixedTranspose(a mixedMatrix) mixedMatrix {
	z := mixedZeros(len(a[0]), len(a), len(a[0][0].d))
	for i := range a {
		for j := range a[i] {
			z[j][i] = a[i][j]
		}
	}
	return z
}
func mixedProduct(a, b mixedMatrix) mixedMatrix {
	z := mixedZeros(len(a), len(b[0]), len(a[0][0].d))
	for i := range z {
		for j := range z[i] {
			for k := range b {
				z[i][j] = z[i][j].add(a[i][k].mul(b[k][j]))
			}
		}
	}
	return z
}

// LDL has no square roots and proves positive definiteness by positive pivot
// intervals. The inverse and log determinant carry all interval derivatives.
func mixedInverse(t *testing.T, a mixedMatrix) (mixedMatrix, mixedJet) {
	n, dim := len(a), len(a[0][0].d)
	l := mixedZeros(n, n, dim)
	d := make([]mixedJet, n)
	dinv := make([]mixedJet, n)
	logdet := mixedNumber(0, dim)
	for i := 0; i < n; i++ {
		l[i][i] = mixedNumber(1, dim)
		for j := 0; j < i; j++ {
			v := a[i][j]
			for k := 0; k < j; k++ {
				v = v.sub(l[i][k].mul(d[k]).mul(l[j][k]))
			}
			l[i][j] = v.mul(dinv[j])
		}
		d[i] = a[i][i]
		for k := 0; k < i; k++ {
			d[i] = d[i].sub(l[i][k].mul(l[i][k]).mul(d[k]))
		}
		if d[i].v.lo.Sign() <= 0 {
			t.Fatal("Gaussian matrix is not certified positive definite")
		}
		dinv[i] = d[i].inv(t)
		logdet = logdet.add(d[i].log(t))
	}
	u := mixedZeros(n, n, dim)
	for j := 0; j < n; j++ {
		for i := 0; i < n; i++ {
			if i == j {
				u[i][j] = mixedNumber(1, dim)
			}
			for k := 0; k < i; k++ {
				u[i][j] = u[i][j].sub(l[i][k].mul(u[k][j]))
			}
		}
	}
	z := mixedZeros(n, n, dim)
	for i := range z {
		for j := range z[i] {
			for k := 0; k < n; k++ {
				z[i][j] = z[i][j].add(u[k][i].mul(u[k][j]).mul(dinv[k]))
			}
		}
	}
	return z, logdet
}

func TestMixedIntervalDerivatives(t *testing.T) {
	x := mixedConstant(pqlPoint(big.NewRat(3, 2)), 1)
	x.d[0] = pqlPoint(big.NewRat(1, 1))
	// log(x) + 1/x has derivatives (x-1)/x^2 and (2-x)/x^3.
	y := x.log(t).add(x.inv(t))
	for i, want := range []*big.Rat{big.NewRat(2, 9), big.NewRat(4, 27)} {
		got := y.d[0]
		if i == 1 {
			got = y.h[0][0]
		}
		if got.lo.Cmp(want) > 0 || got.hi.Cmp(want) < 0 {
			t.Fatal("analytic derivative interval")
		}
	}
	a := mixedMatrix{{x.add(mixedNumber(2, 1)), mixedNumber(1, 1)}, {mixedNumber(1, 1), x}}
	inv, _ := mixedInverse(t, a)
	identity := mixedProduct(a, inv)
	for i := range identity {
		for j, z := range identity[i] {
			want := new(big.Rat)
			if i == j {
				want.SetInt64(1)
			}
			if z.v.lo.Cmp(want) > 0 || z.v.hi.Cmp(want) < 0 || z.d[0].lo.Sign() > 0 || z.d[0].hi.Sign() < 0 || z.h[0][0].lo.Sign() > 0 || z.h[0][0].hi.Sign() < 0 {
				t.Fatal("differentiated inverse enclosure")
			}
		}
	}
}
