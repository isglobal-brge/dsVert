//go:build dsvert_p5_test

package mpc

// Public cluster/wave structure, general nonlinear GEE equations and sandwich
// meat at supplied coefficients/correlation. This is not a fitted GEE root.
import (
	"encoding/json"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
	"math"
	"math/big"
	"os"
	"sort"
	"testing"
	"time"
)

type generalGEEData struct {
	X                           [][]float64
	Y, Beta                     []float64
	Cluster, Wave, ColumnOwners []int
	Owners                      int
	Family, Correlation         string
	R                           [][]float64
}

func generalGEE(t *testing.T, d generalGEEData) map[string]any {
	start := time.Now()
	n, p := len(d.Y), len(d.Beta)
	m := len(d.R)
	if n < 1 || p < 1 || m < 1 || len(d.X) != n || len(d.Cluster) != n || len(d.Wave) != n || len(d.ColumnOwners) != p || d.Owners < 2 || d.Owners > 3 || (d.Family != "binomial" && d.Family != "poisson") {
		t.Fatal("general GEE shape")
	}
	if d.Correlation != "exchangeable" && d.Correlation != "ar1" && d.Correlation != "unstructured" {
		t.Fatal("general GEE correlation")
	}
	norm := 0.0
	for _, v := range d.Beta {
		if v < 0 {
			norm -= v
		} else {
			norm += v
		}
	}
	if norm > .5 {
		t.Fatal("general GEE coefficient band")
	}
	for _, o := range d.ColumnOwners {
		if o < 0 || o >= d.Owners {
			t.Fatal("general GEE owner")
		}
	}
	for _, row := range d.R {
		if len(row) != m {
			t.Fatal("general GEE correlation shape")
		}
	}
	for j, row := range d.R {
		for k, v := range row {
			if new(big.Rat).SetFloat64(v) == nil || v != d.R[k][j] {
				t.Fatal("general GEE correlation symmetry")
			}
		}
	}
	for j, row := range d.R {
		for k, v := range row {
			if j == k && v != 1 || math.Abs(v) > 1 {
				t.Fatal("working correlation diagonal or range")
			}
			if d.Correlation == "exchangeable" && j != k && v != d.R[0][1] {
				t.Fatal("exchangeable matrix mismatch")
			}
			if d.Correlation == "ar1" && m > 1 && math.Abs(v-math.Pow(d.R[0][1], math.Abs(float64(j-k)))) > 1e-15 {
				t.Fatal("AR1 matrix mismatch")
			}
		}
	}
	clusters := map[int][]int{}
	seen := map[[2]int]bool{}
	for i, row := range d.X {
		if len(row) != p || d.Y[i] < 0 || d.Y[i] > 2 || d.Family == "binomial" && d.Y[i] > 1 || d.Cluster[i] < 0 || d.Wave[i] < 0 || d.Wave[i] >= m {
			t.Fatal("general GEE row")
		}
		for _, x := range row {
			z := new(big.Rat).SetFloat64(x)
			if z == nil || new(big.Rat).Abs(z).Cmp(big.NewRat(1, 1)) > 0 {
				t.Fatal("general GEE covariate domain")
			}
		}
		key := [2]int{d.Cluster[i], d.Wave[i]}
		if seen[key] {
			t.Fatal("duplicated cluster wave")
		}
		seen[key] = true
		clusters[d.Cluster[i]] = append(clusters[d.Cluster[i]], i)
	}
	f := uint(192)
	bound := pow2(f*uint(d.Owners) + 16)
	chain := cross.NewSyntheticShares(t, d.Owners, 1, bound)
	factors := make([][]*big.Int, d.Owners)
	for o := range factors {
		factors[o] = make([]*big.Int, n)
		for i, row := range d.X {
			eta := new(big.Rat)
			for j, x := range row {
				if d.ColumnOwners[j] == o {
					eta.Add(eta, new(big.Rat).Mul(new(big.Rat).SetFloat64(d.Beta[j]), new(big.Rat).SetFloat64(x)))
				}
			}
			eta.Quo(eta, big.NewRat(2, 1))
			factors[o][i] = generalLocalExp(t, eta, f)
		}
	}
	shares, alpha := chain.Convert(t, [][][]*big.Int{factors})
	raw := chain.DealerTotalsForTest(t, shares, alpha, bound)
	g := &numericGraph{fraction: f}
	a := generalGraph{g, t}
	entries := []*big.Int{}
	input := func(v *big.Int, lo, hi, err *big.Rat) int {
		k := len(entries)
		entries = append(entries, v)
		return pqlGraphInput(g, k, lo, hi, err)
	}
	xt := make([][]int, n)
	rt := make([]int, n)
	scale := a.number(0)
	for i, row := range d.X {
		ex := input(roundRat(new(big.Rat).SetFrac(raw[i], pow2(f*uint(d.Owners))), f), big.NewRat(3, 4), big.NewRat(4, 3), new(big.Rat).Mul(big.NewRat(int64(9*d.Owners+1), 1), fixed.ULP(f)))
		y := input(roundRat(new(big.Rat).SetFloat64(d.Y[i]), f), big.NewRat(0, 1), big.NewRat(2, 1), fixed.ULP(f))
		rt[i] = a.sub(a.mul(y, g.inverse(ex, 10)), ex)
		weightRoot := ex
		if d.Family == "binomial" {
			rt[i] = a.add(rt[i], a.mul(y, ex))
			weightRoot = a.mul(ex, g.inverse(a.add(a.number(1), a.mul(ex, ex)), 10))
		}
		xt[i] = make([]int, p)
		for j, x := range row {
			v := input(roundRat(new(big.Rat).SetFloat64(x), f), big.NewRat(-1, 1), big.NewRat(1, 1), fixed.ULP(f))
			xt[i][j] = a.mul(weightRoot, v)
		}
		scale = a.add(scale, a.mul(rt[i], rt[i]))
	}
	A, meat := a.zeros(p, p), a.zeros(p, p)
	score := make([]int, p)
	for j := range score {
		score[j] = a.number(0)
	}
	pairs := a.zeros(m, m)
	// Sort public cluster labels so graph schedules are identical across runs.
	keys := []int{}
	for k := range clusters {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	for _, key := range keys {
		rows := clusters[key]
		R := mixedZeros(len(rows), len(rows), 0)
		for j, i := range rows {
			for k, l := range rows {
				R[j][k] = mixedConstant(pqlPoint(new(big.Rat).SetFloat64(d.R[d.Wave[i]][d.Wave[l]])), 0)
			}
		}
		inverse, _ := mixedInverse(t, R)
		U := make([]int, p)
		for j := range U {
			U[j] = a.number(0)
		}
		for j, i := range rows {
			for k, l := range rows {
				c := pqlParameter(g, inverse[j][k].v)
				for b := 0; b < p; b++ {
					U[b] = a.add(U[b], a.mul(c, a.mul(xt[i][b], rt[l])))
					for e := 0; e < p; e++ {
						A[b][e] = a.add(A[b][e], a.mul(c, a.mul(xt[i][b], xt[l][e])))
					}
				}
				pairs[d.Wave[i]][d.Wave[l]] = a.add(pairs[d.Wave[i]][d.Wave[l]], a.mul(rt[i], rt[l]))
			}
		}
		for j := range U {
			score[j] = a.add(score[j], U[j])
			for k := range U {
				meat[j][k] = a.add(meat[j][k], a.mul(U[j], U[k]))
			}
		}
	}
	out := append([]int(nil), score...)
	for _, matrix := range [][][]int{A, meat, pairs} {
		for _, row := range matrix {
			out = append(out, row...)
		}
	}
	out = append(out, scale)
	for j, k := range out {
		if g.bound(k).Error().Cmp(big.NewRat(1, 1000000000)) >= 0 {
			t.Fatalf("GEE equation preflight output %d error %g", j, toFloat(g.bound(k).Error()))
		}
	}
	t.Logf("general GEE %s %s n=%d owners=%d nodes=%d", d.Family, d.Correlation, n, d.Owners, len(g.nodes))
	values, metrics := generalRun(t, g, entries, out, d.Owners)
	v, bounds := generalOutputBounds(t, g, out, values)
	return map[string]any{"family": d.Family, "correlation": d.Correlation, "n": n, "p": p, "owners": d.Owners, "score": v[:p], "bread": v[p : p+p*p], "meat": v[p+p*p : p+2*p*p], "pearson_pairs": v[p+2*p*p : len(v)-1], "pearson_square": v[len(v)-1], "absolute_error_bounds": bounds, "numerical_certificate_scope": "estimating equation, bread, sandwich meat and Pearson moments at supplied coefficients/correlation", "whole_fit_certificate": false, "production_release": false, "guard_integrated": false, "released_cluster_values": false, "public_structure": true, "chain": chain.Measurement(), "engine": metrics, "wall_seconds": time.Since(start).Seconds()}
}
func TestGeneralGEEFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_GENERAL_GEE_INPUT")
	if path == "" {
		t.Skip("explicit public-structure nonlinear GEE fixture")
	}
	data, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var d generalGEEData
	if e = decodeDesignFixture(data, &d); e != nil {
		t.Fatal(e)
	}
	result := generalGEE(t, d)
	encoded, e := json.Marshal(result)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(os.Getenv("DSVERT_P5_GENERAL_GEE_OUTPUT"), encoded, 0600); e != nil {
		t.Fatal(e)
	}
}
