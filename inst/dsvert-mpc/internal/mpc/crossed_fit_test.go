//go:build dsvert_p5_test

package mpc

// Balanced, fully crossed Gaussian REML. Orthogonal eigenspaces give exact
// rational variance estimates from admitted linear grouped moments. No
// nonlinear group quantity is released. This is a fixed test compiler only.
import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

type crossedData struct {
	X, Y   []int64
	A, B   []int
	Owners int
}

func TestCrossedFitFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_CROSSED_INPUT")
	if path == "" {
		t.Skip("explicit crossed REML numerical fit")
	}
	start := time.Now()
	data, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var d crossedData
	if e = json.Unmarshal(data, &d); e != nil {
		t.Fatal(e)
	}
	n := len(d.Y)
	if d.Owners < 2 || d.Owners > 3 || n == 0 || len(d.X) != n || len(d.A) != n || len(d.B) != n {
		t.Fatal("crossed fixture shape")
	}
	na, nb := 0, 0
	for i := range d.Y {
		if d.A[i] < 0 || d.B[i] < 0 {
			t.Fatal("crossed labels")
		}
		na = max(na, d.A[i]+1)
		nb = max(nb, d.B[i]+1)
	}
	cells := make([]int, na*nb)
	sx := make([]int64, na*nb)
	for i := range d.Y {
		if (d.X[i] != -2 && d.X[i] != 2) || d.Y[i] < -16 || d.Y[i] > 16 {
			t.Fatal("crossed integer band")
		}
		c := d.A[i]*nb + d.B[i]
		cells[c]++
		sx[c] += d.X[i]
	}
	if na < 2 || nb < 2 || cells[0] < 10 {
		t.Fatal("crossed group/cell admission")
	}
	for i, c := range cells {
		if c != cells[0] || sx[i] != 0 {
			t.Fatal("crossed balanced orthogonal design required")
		}
	}
	// nfilter.subset=5, nfilter.tab=5, nfilter.glm=3 with two fixed columns.
	// Each nonempty cell and marginal group passes before grouped totals move.
	outputs := 4 + na + nb
	terms := make([][][]*big.Int, n)
	for i := range terms {
		terms[i] = make([][]*big.Int, d.Owners)
		for o := range terms[i] {
			terms[i][o] = make([]*big.Int, outputs)
			for k := range terms[i][o] {
				terms[i][o][k] = big.NewInt(1)
			}
			if o == 0 {
				terms[i][o][2].SetInt64(d.X[i] * d.X[i])
				terms[i][o][3].SetInt64(d.X[i])
			}
			if o == d.Owners-1 {
				terms[i][o][0].SetInt64(d.Y[i])
				terms[i][o][1].SetInt64(d.Y[i] * d.Y[i])
				terms[i][o][3].Mul(terms[i][o][3], big.NewInt(d.Y[i]))
				for a := 0; a < na; a++ {
					terms[i][o][4+a].SetInt64(0)
					if a == d.A[i] {
						terms[i][o][4+a].SetInt64(d.Y[i])
					}
				}
				for b := 0; b < nb; b++ {
					terms[i][o][4+na+b].SetInt64(0)
					if b == d.B[i] {
						terms[i][o][4+na+b].SetInt64(d.Y[i])
					}
				}
			}
		}
	}
	chain := cross.NewSyntheticTotals(t, d.Owners, max(n, outputs), pow2(64))
	// Total's single-lane interface is used independently per admitted moment.
	totals := make([]*big.Rat, outputs)
	for k := range totals {
		lane := make([][][]*big.Int, n)
		for i := range lane {
			lane[i] = make([][]*big.Int, d.Owners)
			for o := range lane[i] {
				lane[i][o] = []*big.Int{terms[i][o][k]}
			}
		}
		totals[k] = new(big.Rat).SetInt(chain.Total(t, lane, pow2(64)))
	}
	add := func(a, b *big.Rat) *big.Rat { return new(big.Rat).Add(a, b) }
	sub := func(a, b *big.Rat) *big.Rat { return new(big.Rat).Sub(a, b) }
	mul := func(a, b *big.Rat) *big.Rat { return new(big.Rat).Mul(a, b) }
	div := func(a, b *big.Rat) *big.Rat { return new(big.Rat).Quo(a, b) }
	N := big.NewRat(int64(n), 1)
	mean := div(totals[0], N)
	slope := div(totals[3], totals[2])
	center := div(mul(totals[0], totals[0]), N)
	sa, sb := new(big.Rat), new(big.Rat)
	for _, v := range totals[4 : 4+na] {
		sa.Add(sa, div(mul(v, v), big.NewRat(int64(n/na), 1)))
	}
	for _, v := range totals[4+na:] {
		sb.Add(sb, div(mul(v, v), big.NewRat(int64(n/nb), 1)))
	}
	sa.Sub(sa, center)
	sb.Sub(sb, center)
	df := []int{na - 1, nb - 1, n - na - nb}
	residual := sub(sub(sub(totals[1], center), sa), add(sb, div(mul(totals[3], totals[3]), totals[2])))
	lambdaA, lambdaB, sigma := div(sa, big.NewRat(int64(df[0]), 1)), div(sb, big.NewRat(int64(df[1]), 1)), div(residual, big.NewRat(int64(df[2]), 1))
	va, vb := div(sub(lambdaA, sigma), big.NewRat(int64(n/na), 1)), div(sub(lambdaB, sigma), big.NewRat(int64(n/nb), 1))
	if va.Sign() <= 0 || vb.Sign() <= 0 || sigma.Sign() <= 0 || totals[2].Sign() <= 0 {
		t.Fatal("crossed REML interior required")
	}
	covariance := []*big.Rat{div(sub(add(lambdaA, lambdaB), sigma), N), div(sigma, totals[2])}
	coefficients := []float64{toFloat(mean), toFloat(slope)}
	variances := []float64{toFloat(va), toFloat(vb), toFloat(sigma)}
	ce, seError := new(big.Rat), new(big.Rat)
	ses := make([]float64, 2)
	for _, v := range []*big.Rat{mean, slope, va, vb, sigma} {
		delta := new(big.Rat).Abs(sub(v, new(big.Rat).SetFloat64(toFloat(v))))
		if delta.Cmp(ce) > 0 {
			ce.Set(delta)
		}
	}
	for i, v := range covariance {
		ses[i] = math.Sqrt(toFloat(v))
		z := new(big.Rat).SetFloat64(ses[i])
		delta := div(new(big.Rat).Abs(sub(mul(z, z), v)), z)
		if delta.Cmp(seError) > 0 {
			seError.Set(delta)
		}
	}
	// REML includes log |X'X|. The constant log(2*pi) is enclosed by
	// adjacent binary64 endpoints for pi, then the certified log series.
	pi := new(big.Rat).SetFloat64(math.Pi)
	piError := new(big.Rat).SetFloat64(math.Nextafter(math.Pi, math.Inf(1)) - math.Pi)
	log2pi, le := laplacePublicLog(mul(big.NewRat(2, 1), pi))
	le.Add(le, piError) // |d log(x)/dx| <= 1 here.
	ll := mul(big.NewRat(int64(n-2), 1), add(log2pi, big.NewRat(1, 1)))
	llError := mul(big.NewRat(int64(n-2), 1), le)
	for j, v := range []*big.Rat{lambdaA, lambdaB, sigma} {
		l, err := laplacePublicLog(v)
		ll.Add(ll, mul(big.NewRat(int64(df[j]), 1), l))
		llError.Add(llError, mul(big.NewRat(int64(df[j]), 1), err))
	}
	for _, v := range []*big.Rat{N, totals[2]} {
		l, err := laplacePublicLog(v)
		ll.Add(ll, l)
		llError.Add(llError, err)
	}
	ll.Quo(ll, big.NewRat(-2, 1))
	llError.Quo(llError, big.NewRat(2, 1))
	llError.Add(llError, new(big.Rat).Abs(sub(ll, new(big.Rat).SetFloat64(toFloat(ll)))))
	components := map[string]fixed.ErrorComponent{}
	for _, name := range []string{"input-quantization", "local-factor-evaluation", "chain-reduction", "mpc-arithmetic", "approximation", "solver-conditioning", "release-conversion"} {
		components[name] = fixed.ErrorComponent{Coefficient: new(big.Rat), StandardError: new(big.Rat), Objective: new(big.Rat)}
	}
	components["release-conversion"] = fixed.ErrorComponent{Coefficient: ce, StandardError: seError, Objective: laplaceError(llError)}
	cert, e := fixed.Assemble(components, new(big.Rat).Abs(ll))
	if e != nil || !cert.Complete || !cert.Pass {
		t.Fatal("crossed REML certificate", e)
	}
	result := map[string]any{"family": "gaussian-crossed-reml", "n": n, "owners": d.Owners, "coefficients": coefficients, "variance_components": variances, "se": ses, "loglik": toFloat(ll), "certificate": cert, "chain": chain.Measurement(), "preprocessing": "chain-only", "test_dealer_entry": false, "whole_fit_certificate": true, "production_release": false, "guard_integrated": false, "cell_minimum": cells[0], "group_levels": []int{na, nb}, "wall_seconds": time.Since(start).Seconds(), "scope": "balanced complete crossing with an orthogonal covariate; Gaussian REML; interior variance estimates; admitted linear group totals"}
	encoded, e := json.Marshal(result)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(os.Getenv("DSVERT_P5_CROSSED_OUTPUT"), encoded, 0600); e != nil {
		t.Fatal(e)
	}
	t.Log(fmt.Sprintf("crossed REML owners=%d n=%d", d.Owners, n))
}
