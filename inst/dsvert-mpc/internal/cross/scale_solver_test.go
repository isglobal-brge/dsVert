//go:build dsvert_p5_test

package cross

import (
	"fmt"
	"math/big"
	"testing"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

// Only the public optimizer uses this approximate inverse. Its candidate is
// evaluated again by the protected graph, and the final exact-rational root
// and covariance certificates remain unchanged. No acceptance bound relies
// on this inverse or on its residual. Avoiding exact elimination here keeps
// intermediate rational denominators from growing with every dense pivot.
func scaleSolverInverse(a fixed.Matrix, precision uint) (fixed.Matrix, error) {
	fl := func() *big.Float { return new(big.Float).SetPrec(precision) }
	n := len(a)
	v := make([][]*big.Float, n)
	for i := range v {
		v[i] = make([]*big.Float, 2*n)
		for j := range v[i] {
			v[i][j] = fl()
			if j < n {
				v[i][j].SetRat(a[i][j])
			}
		}
		v[i][n+i].SetInt64(1)
	}
	for j := 0; j < n; j++ {
		pivot := j
		for i := j + 1; i < n; i++ {
			if fl().Abs(v[i][j]).Cmp(fl().Abs(v[pivot][j])) > 0 {
				pivot = i
			}
		}
		if v[pivot][j].Sign() == 0 {
			return nil, fmt.Errorf("singular public optimizer Jacobian")
		}
		v[j], v[pivot] = v[pivot], v[j]
		c := fl().Set(v[j][j])
		for k := j; k < 2*n; k++ {
			v[j][k].Quo(v[j][k], c)
		}
		for i := 0; i < n; i++ {
			if i == j || v[i][j].Sign() == 0 {
				continue
			}
			c := fl().Set(v[i][j])
			for k := j; k < 2*n; k++ {
				v[i][k].Sub(v[i][k], fl().Mul(c, v[j][k]))
			}
		}
	}
	out := make(fixed.Matrix, n)
	for i := range out {
		out[i] = make([]*big.Rat, n)
		for j := range out[i] {
			out[i][j], _ = v[i][n+j].Rat(nil)
			if out[i][j] == nil {
				return nil, fmt.Errorf("nonfinite public optimizer inverse")
			}
		}
	}
	return out, nil
}

func TestScaleSolverInverse(t *testing.T) {
	const n = 60
	a := make(fixed.Matrix, n)
	for i := range a {
		a[i] = make([]*big.Rat, n)
		for j := range a[i] {
			a[i][j] = big.NewRat(int64((i+j)%7-3), 8)
			if i == j {
				a[i][j].Add(a[i][j], scaleRat(n))
			}
		}
	}
	b, err := scaleSolverInverse(a, 192)
	if err != nil {
		t.Fatal(err)
	}
	r := srproduct(a, b)
	for i := range r {
		r[i][i].Sub(r[i][i], scaleRat(1))
	}
	if srnorm(r).Cmp(fixed.ULP(160)) >= 0 {
		t.Fatal("public optimizer inverse residual")
	}
	pivot := fixed.Matrix{{scaleRat(0), scaleRat(1)}, {scaleRat(1), scaleRat(-1)}}
	b, err = scaleSolverInverse(pivot, 192)
	if err != nil || b[0][0].Cmp(scaleRat(1)) != 0 || b[1][1].Sign() != 0 {
		t.Fatal("public pivot", err)
	}
	if _, err = scaleSolverInverse(fixed.Matrix{{scaleRat(1), scaleRat(2)}, {scaleRat(2), scaleRat(4)}}, 192); err == nil {
		t.Fatal("singular optimizer system accepted")
	}
}
