//go:build dsvert_p5_test

package mpc

import (
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
	"math/big"
	"testing"
)

// Matrix Newton with a spectral residual bound, for the guard's inverse.
// Let B=A/U, a=lower/U and E=I-BY. Exactly, Y(2I-BY) has residual E^2.
// For rounded B, ||delta B||2<=dB. Each matrix product has rounding norm
// at most q^2 ulp(f). Since ||Y||2<=(1+rho)/a, a complete next bound is
// rho' = rho^2 + ||Y||^2 dB + ||Y|| q^2 ulp + q^2 ulp.
// Rebounding Y to B^-1 with error rho/a uses this identity, not sampled
// inverses or unproved per-entry independence. All dimensions/bands are public.
func (a generalGraph) residualInverse(A [][]int, lower, upper *big.Rat) [][]int {
	n := len(A)
	g := a.g
	power := ceilLog2(upper)
	U := rat2(power)
	alpha := new(big.Rat).Quo(lower, U)
	B := a.zeros(n, n)
	dB := new(big.Rat)
	for i := range B {
		for j := range B[i] {
			B[i][j] = a.rangeOf(g.shift(A[i][j], power), big.NewRat(-1, 1), big.NewRat(1, 1))
			if g.bound(B[i][j]).Error().Cmp(dB) > 0 {
				dB.Set(g.bound(B[i][j]).Error())
			}
		}
	}
	dB.Mul(dB, big.NewRat(int64(n), 1))
	round := new(big.Rat).Mul(big.NewRat(int64(n*n), 1), fixed.ULP(g.fraction))
	rho := new(big.Rat).Sub(big.NewRat(1, 1), alpha)
	bound := new(big.Rat).Inv(alpha)
	Y := a.zeros(n, n)
	rebind := func(v int, r *big.Rat) int {
		b, e := fixed.New(new(big.Rat).Neg(bound), bound, laplaceGraphError(g, new(big.Rat).Quo(r, alpha)), g.fraction)
		if e != nil {
			a.t.Fatal(e)
		}
		return g.rebound(v, b)
	}
	for i := range Y {
		for j := range Y[i] {
			if i == j {
				Y[i][j] = a.number(1)
			}
			Y[i][j] = rebind(Y[i][j], rho)
		}
	}
	target := new(big.Rat).Mul(lower, fixed.ULP(g.fraction/2))
	for pass := 0; rho.Cmp(target) > 0; pass++ {
		if pass > 64 {
			a.t.Fatal("guard inverse needs greater precision or a narrower public spectral domain")
		}
		norm := new(big.Rat).Quo(new(big.Rat).Add(big.NewRat(1, 1), rho), alpha)
		pe := new(big.Rat).Add(new(big.Rat).Mul(dB, norm), round)
		next := new(big.Rat).Add(new(big.Rat).Mul(rho, rho), new(big.Rat).Add(new(big.Rat).Mul(norm, pe), round))
		next = laplaceGraphError(g, next)
		if next.Cmp(rho) >= 0 {
			a.t.Fatal("guard inverse precision cannot certify contraction")
		}
		P := a.zeros(n, n)
		for i := range P {
			for j := range P[i] {
				for k := 0; k < n; k++ {
					P[i][j] = a.add(P[i][j], a.mul(B[i][k], Y[k][j]))
				}
				exact := new(big.Rat)
				if i == j {
					exact.SetInt64(1)
				}
				b, e := fixed.New(exact, exact, laplaceGraphError(g, new(big.Rat).Add(rho, pe)), g.fraction)
				if e != nil {
					a.t.Fatal(e)
				}
				P[i][j] = g.rebound(P[i][j], b)
				P[i][j] = g.neg(P[i][j])
				if i == j {
					P[i][j] = a.add(a.number(2), P[i][j])
				}
			}
		}
		Z := a.zeros(n, n)
		for i := range Z {
			for j := range Z[i] {
				for k := 0; k < n; k++ {
					Z[i][j] = a.add(Z[i][j], a.mul(Y[i][k], P[k][j]))
				}
				Z[i][j] = rebind(Z[i][j], next)
			}
		}
		Y, rho = Z, next
	}
	for i := range Y {
		for j := range Y[i] {
			Y[i][j] = g.shift(Y[i][j], power)
		}
	}
	// The exact inverse is symmetric. Averaging the two rounded entries keeps
	// that enclosure and permits the person trace to use a triangular sum.
	for i := range Y {
		for j := 0; j < i; j++ {
			v := g.shift(a.add(Y[i][j], Y[j][i]), 1)
			Y[i][j], Y[j][i] = v, v
		}
	}
	return Y
}

func TestGeneralGuardInverse(t *testing.T) {
	for _, owners := range []int{2, 3} {
		g := &numericGraph{fraction: 96}
		a := generalGraph{g, t}
		A := a.zeros(3, 3)
		v := []int64{5, 1, 2, 1, 4, 0, 2, 0, 6}
		inputs := make([]*big.Int, 9)
		for i := range A {
			for j := range A[i] {
				k := 3*i + j
				A[i][j] = pqlGraphInput(g, k, big.NewRat(-8, 1), big.NewRat(8, 1), new(big.Rat))
				inputs[k] = new(big.Int).Mul(big.NewInt(v[k]), pow2(g.fraction))
			}
		}
		inverse := a.residualInverse(A, big.NewRat(1, 1), big.NewRat(16, 1))
		out := []int{}
		for _, row := range inverse {
			out = append(out, row...)
		}
		actual, _ := generalRun(t, g, inputs, out, owners)
		exact := mixedZeros(3, 3, 0)
		for i := range exact {
			for j := range exact[i] {
				exact[i][j] = mixedNumber(v[3*i+j], 0)
			}
		}
		ref, _ := mixedInverse(t, exact)
		for i, node := range out {
			want := ref[i/3][i%3].v
			error := new(big.Rat).Add(g.bound(node).Error(), want.errorAt(want.center()))
			if new(big.Rat).Abs(new(big.Rat).Sub(actual[i], want.center())).Cmp(error) > 0 {
				t.Fatal("guard inverse residual enclosure")
			}
		}
	}
}
