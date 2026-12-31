//go:build dsvert_p5_test

package mpc

import (
	"encoding/json"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
	"math"
	"math/big"
	"os"
	"testing"
	"time"
)

type generalMultiData struct {
	X               [][]float64
	Y               []int
	Eligibility     [][]int64
	ColumnOwners    []int
	Owners, Classes int
}

func generalMultinomial(t *testing.T, d generalMultiData) map[string]any {
	start := time.Now()
	n, K := len(d.Y), d.Classes
	p := len(d.ColumnOwners)
	q := (K - 1) * p
	if n < 1 || p < 1 || len(d.X) != n || len(d.Eligibility) != d.Owners || (K != 3 && K != 4) || d.Owners < 2 || d.Owners > 3 {
		t.Fatal("private general multinomial shape")
	}
	for _, o := range d.ColumnOwners {
		if o < 0 || o >= d.Owners {
			t.Fatal("multinomial column owner")
		}
	}
	for _, e := range d.Eligibility {
		if len(e) != n {
			t.Fatal("eligibility shape")
		}
		for _, v := range e {
			if v != 0 && v != 1 {
				t.Fatal("eligibility bit")
			}
		}
	}
	gram := mixedZeros(p, p, 0)
	for i, row := range d.X {
		if len(row) != p || d.Y[i] < 0 || d.Y[i] >= K {
			t.Fatal("multinomial row")
		}
		keep := int64(1)
		for _, v := range d.Eligibility {
			keep *= v[i]
		}
		for j, x := range row {
			z := new(big.Rat).SetFloat64(x)
			if z == nil || new(big.Rat).Abs(z).Cmp(big.NewRat(1, 1)) > 0 {
				t.Fatal("multinomial design domain")
			}
			for k, y := range row {
				gram[j][k] = gram[j][k].add(mixedConstant(pqlPoint(new(big.Rat).Mul(big.NewRat(keep, 1), new(big.Rat).Mul(z, new(big.Rat).SetFloat64(y)))), 0))
			}
		}
	}
	// Synthetic-domain assertion: Gram>16I, uniformly for the private cohort.
	// On the declared logit band, W >= I/64 for K<=4; hence information> I/4.
	for j := range gram {
		gram[j][j] = gram[j][j].sub(mixedNumber(16, 0))
	}
	mixedInverse(t, gram)
	f := uint(96)
	bound := pow2(f*uint(d.Owners) + 16)
	chain := cross.NewSyntheticShares(t, d.Owners, 1, bound)
	beta := make([]*big.Rat, q)
	for j := range beta {
		beta[j] = new(big.Rat)
	}
	var finalG *numericGraph
	var finalOutputs []int
	var finalValues []*big.Rat
	metrics := []map[string]any{}
	passes := 0
	final := false
	for ; passes < 12; passes++ {
		for c := 0; c < K-1; c++ {
			norm := new(big.Rat)
			for j := 0; j < p; j++ {
				norm.Add(norm, new(big.Rat).Abs(beta[c*p+j]))
			}
			if norm.Cmp(big.NewRat(1, 2)) >= 0 {
				t.Fatal("multinomial iterate leaves declared predictor band")
			}
		}
		g := &numericGraph{fraction: f}
		a := generalGraph{g, t}
		entries := []*big.Int{}
		input := func(x *big.Int, lo, hi *big.Rat, frac uint, err *big.Rat) int {
			b, e := fixed.New(lo, hi, err, frac)
			if e != nil {
				t.Fatal(e)
			}
			k := len(entries)
			entries = append(entries, x)
			return g.node(numericNode{op: "input", a: k, bound: b})
		}
		// Reuse every owner's contribution to the row exponentials and eligibility
		// inside C1. The dealer is the sole reconstruction boundary for test entry.
		terms := make([][]*big.Int, d.Owners)
		for o := range terms {
			terms[o] = make([]*big.Int, n*K)
			for i := 0; i < n; i++ {
				terms[o][i*K] = big.NewInt(d.Eligibility[o][i])
				for c := 0; c < K-1; c++ {
					eta := new(big.Rat)
					for j, x := range d.X[i] {
						if d.ColumnOwners[j] == o {
							eta.Add(eta, new(big.Rat).Mul(beta[c*p+j], new(big.Rat).SetFloat64(x)))
						}
					}
					terms[o][i*K+c+1] = generalLocalExp(t, eta, f)
				}
			}
		}
		shares, alpha := chain.Convert(t, [][][]*big.Int{terms})
		raw := chain.DealerTotalsForTest(t, shares, alpha, bound)
		// Products of at most three factors <=5/3; telescoping gives <=9m ulp.
		expError := new(big.Rat).Mul(big.NewRat(int64(9*d.Owners), 1), fixed.ULP(f))
		I := a.zeros(q, q)
		score := make([]int, q)
		for j := range score {
			score[j] = a.number(0)
		}
		ll := a.number(0)
		rows := make([][][]int, n)
		counts := make([]int, K+1)
		for j := range counts {
			counts[j] = g.public(new(big.Rat), 0)
		}
		for i := 0; i < n; i++ {
			mask := input(raw[i*K], big.NewRat(0, 1), big.NewRat(1, 1), 0, new(big.Rat))
			counts[K] = g.add(counts[K], mask)
			x := make([]int, p)
			for j, v := range d.X[i] {
				x[j] = input(roundRat(new(big.Rat).SetFloat64(v), f), big.NewRat(-1, 1), big.NewRat(1, 1), f, fixed.ULP(f))
			}
			prob := make([]int, K-1)
			den := a.number(1)
			for c := range prob {
				v := new(big.Rat).SetFrac(raw[i*K+c+1], pow2(f*uint(d.Owners)))
				encoded := roundRat(v, f)
				prob[c] = input(encoded, big.NewRat(3, 5), big.NewRat(5, 3), f, new(big.Rat).Add(expError, fixed.ULP(f)))
				den = a.add(den, prob[c])
			}
			inv := g.inverse(den, 10)
			for c := range prob {
				prob[c] = a.rangeOf(a.mul(prob[c], inv), big.NewRat(0, 1), big.NewRat(1, 1))
			}
			rowll := a.number(0)
			if final {
				rowll = g.neg(generalLog(t, g, den))
			}
			y := make([]int, K)
			for c := range y {
				v := int64(0)
				if d.Y[i] == c {
					v = 1
				}
				y[c] = input(big.NewInt(v), big.NewRat(0, 1), big.NewRat(1, 1), 0, new(big.Rat))
				counts[c] = g.add(counts[c], g.mul(mask, y[c]))
			}
			rows[i] = a.zeros(q, q)
			xx, W := a.zeros(p, p), a.zeros(K-1, K-1)
			for j := 0; j < p; j++ {
				for k := 0; k <= j; k++ {
					xx[j][k] = a.mul(x[j], x[k])
					xx[k][j] = xx[j][k]
				}
			}
			for c := 0; c < K-1; c++ {
				for e := 0; e <= c; e++ {
					v := g.neg(a.mul(prob[c], prob[e]))
					if c == e {
						v = a.add(v, prob[c])
					}
					W[c][e], W[e][c] = v, v
				}
			}
			for r := 0; r < q; r++ {
				c, j := r/p, r%p
				score[r] = a.add(score[r], g.mul(mask, a.mul(x[j], a.sub(g.mul(y[c+1], a.number(1)), prob[c]))))
				if final {
					rowll = a.add(rowll, g.mul(y[c+1], a.scale(x[j], beta[r])))
				}
				for s := 0; s <= r; s++ {
					v := g.mul(mask, a.mul(W[c][s/p], xx[j][s%p]))
					rows[i][r][s], rows[i][s][r] = v, v
					I[r][s] = a.add(I[r][s], v)
					I[s][r] = I[r][s]
				}
			}
			ll = a.add(ll, g.mul(mask, rowll))
		}
		M := a.residualInverse(I, big.NewRat(1, 4), big.NewRat(int64(n*p), 1))
		h := make([]int, n)
		for i := range h {
			h[i] = a.number(0)
			for j := 0; j < q; j++ {
				for k := 0; k <= j; k++ {
					v := a.mul(M[j][k], rows[i][k][j])
					if j != k {
						v = a.scale(v, big.NewRat(2, 1))
					}
					h[i] = a.add(h[i], v)
				}
			}
			h[i] = a.rangeOf(h[i], big.NewRat(0, 1), big.NewRat(int64(q), 1))
		}
		guard := generalGuard{Leverage: h, Minimum: make([]int64, K+1)}
		for j, c := range counts {
			guard.Counts = append(guard.Counts, g.mul(c, a.number(1)))
			guard.Minimum[j] = 5
		}
		guard.Minimum[K] = int64(max(5, 3*q))
		out := append([]int(nil), score...)
		for _, row := range I {
			out = append(out, row...)
		}
		out = append(out, ll)
		t.Logf("private multinomial classes=%d owners=%d pass=%d nodes=%d", K, d.Owners, passes, len(g.nodes))
		values, m := generalRun(t, g, entries, out, d.Owners, guard)
		metrics = append(metrics, m)
		if values == nil {
			return map[string]any{"family": "multinomial-private-general", "n": n, "owners": d.Owners, "classes": K, "admitted": false, "guard_integrated": true, "production_release": false, "whole_fit_certificate": false, "iterations": metrics, "chain": chain.Measurement()}
		}
		info := make(fixed.Matrix, q)
		for j := range info {
			info[j] = values[q+j*q : q+(j+1)*q]
		}
		inverse := multiInverse(info)
		step := make([]*big.Rat, q)
		size := 0.0
		for j := range step {
			step[j] = new(big.Rat)
			for k := range step {
				step[j].Add(step[j], new(big.Rat).Mul(inverse[j][k], values[k]))
			}
			size = math.Max(size, math.Abs(toFloat(step[j])))
		}
		t.Logf("private multinomial step=%g", size)
		// This merely requests the final certified evaluation. The root and
		// complete error budget below decide whether the candidate is accepted.
		if size < 1e-16 && !final {
			final = true
			continue
		}
		if final {
			finalG, finalOutputs, finalValues = g, out, values
			break
		}
		for j := range beta {
			beta[j].Add(beta[j], step[j])
			beta[j].SetFrac(roundRat(beta[j], 192), pow2(192))
		}
	}
	if finalG == nil {
		t.Fatal("private multinomial optimizer exhausted")
	}
	result := generalLikelihoodResult(t, beta, finalG, finalOutputs, finalValues, n)
	for key, value := range map[string]any{"family": "multinomial-private-general", "n": n, "owners": d.Owners, "classes": K, "p": p, "admitted": true, "guard_integrated": true, "guard_k": 5, "guard_tau": "1/2", "guard_method": "top four person-level block traces, certified upwards, every pass", "M_released": false, "test_dealer_entry": true, "preprocessing": "dealer", "iterations": metrics, "chain": chain.Measurement(), "wall_seconds": time.Since(start).Seconds()} {
		result[key] = value
	}
	return result
}
func TestGeneralMultinomialFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_GENERAL_MULTI_INPUT")
	if path == "" {
		t.Skip("explicit private multinomial fixture")
	}
	data, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var d generalMultiData
	if e = decodeDesignFixture(data, &d); e != nil {
		t.Fatal(e)
	}
	result := generalMultinomial(t, d)
	encoded, e := json.Marshal(result)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(os.Getenv("DSVERT_P5_GENERAL_MULTI_OUTPUT"), encoded, 0600); e != nil {
		t.Fatal(e)
	}
}
