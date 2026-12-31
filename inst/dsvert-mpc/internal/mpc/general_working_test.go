//go:build dsvert_p5_test

package mpc

// One conditional penalized working solve, not an outer Laplace or PQL fit.
import (
	"encoding/json"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
	"math/big"
	"os"
	"testing"
	"time"
)

type generalWorkingData struct {
	mixedDesign
	Family      string
	Beta, Modes []float64
	Precision   [][]float64
}

func generalWorking(t *testing.T, d generalWorkingData) map[string]any {
	return generalWorkingAt(t, d, 0)
}

func generalWorkingAt(t *testing.T, d generalWorkingData, minimum uint) map[string]any {
	start := time.Now()
	n, p := len(d.Y), len(d.ColumnOwners)
	if n < 1 || p < 1 || len(d.X) != n || len(d.A) != n || len(d.Beta) != p || d.Owners < 2 || d.Owners > 3 || (d.Family != "binomial" && d.Family != "poisson") {
		t.Fatal("working design shape")
	}
	na, nb := 0, 0
	for i := range d.Y {
		if len(d.X[i]) != p || d.A[i] < 0 {
			t.Fatal("working row")
		}
		na = max(na, d.A[i]+1)
		if d.Structure == "crossed" {
			if len(d.B) != n || d.B[i] < 0 {
				t.Fatal("working crossing")
			}
			nb = max(nb, d.B[i]+1)
		}
	}
	if d.Structure != "slope" && d.Structure != "crossed" {
		t.Fatal("working random structure")
	}
	if d.Structure == "slope" && len(d.Slope) != n {
		t.Fatal("working slope shape")
	}
	q := na + nb
	if d.Structure == "slope" {
		q = 2 * na
	}
	dim := p + q
	if len(d.Modes) != q || len(d.Precision) != q {
		t.Fatal("working covariance shape")
	}
	for _, o := range append(append([]int(nil), d.ColumnOwners...), d.YOwner, d.AOwner, d.BOwner, d.SlopeOwner) {
		if o < 0 || o >= d.Owners {
			t.Fatal("working owner")
		}
	}
	abs := func(v float64, b *big.Rat) {
		x := new(big.Rat).SetFloat64(v)
		if x == nil || new(big.Rat).Abs(x).Cmp(b) > 0 {
			t.Fatal("working fixture domain")
		}
	}
	for i := range d.Y {
		for _, x := range d.X[i] {
			abs(x, big.NewRat(1, 1))
		}
		if d.Y[i] < 0 || d.Y[i] > 2 || d.Family == "binomial" && d.Y[i] > 1 {
			t.Fatal("working response domain")
		}
		if d.Structure == "slope" {
			abs(d.Slope[i], big.NewRat(1, 1))
		}
	}
	betaNorm := new(big.Rat)
	for _, v := range d.Beta {
		abs(v, big.NewRat(1, 4))
		betaNorm.Add(betaNorm, new(big.Rat).Abs(new(big.Rat).SetFloat64(v)))
	}
	if betaNorm.Cmp(big.NewRat(1, 4)) > 0 {
		t.Fatal("working coefficient band")
	}
	for _, v := range d.Modes {
		abs(v, big.NewRat(1, 8))
	}
	for _, row := range d.Precision {
		if len(row) != q {
			t.Fatal("working precision shape")
		}
	}
	for i, row := range d.Precision {
		for j, v := range row {
			abs(v, big.NewRat(64, 1))
			if v != d.Precision[j][i] {
				t.Fatal("working precision symmetry")
			}
		}
	}
	factors, fraction, maxColumn := mixedDesignFactors(t, d.mixedDesign, p, na, nb)
	// The public spectral declaration holds for every working weight in its
	// band. This synthetic input assertion is not production admission. Its
	// matrices/pivots are never released or used to select the native schedule.
	lower, upper := big.NewRat(1, 1), big.NewRat(1024, 1)
	lowWeight, highWeight := big.NewRat(1, 8), big.NewRat(1, 4)
	if d.Family == "poisson" {
		lowWeight, highWeight = big.NewRat(1, 2), big.NewRat(2, 1)
	}
	gram := mixedZeros(dim, dim, 0)
	for i := range factors {
		v := make([]*big.Rat, dim)
		for j := range v {
			x := big.NewInt(1)
			for _, f := range factors[i][j] {
				x.Mul(x, f)
			}
			v[j] = new(big.Rat).SetFrac(x, pow2(fraction))
		}
		for j := range v {
			for k := range v {
				gram[j][k] = gram[j][k].add(mixedConstant(pqlPoint(new(big.Rat).Mul(v[j], v[k])), 0))
			}
		}
	}
	for _, endpoint := range []bool{false, true} {
		A := mixedZeros(dim, dim, 0)
		for i := range A {
			for j := range A[i] {
				w := lowWeight
				if endpoint {
					w = highWeight
				}
				A[i][j] = gram[i][j].mul(mixedConstant(pqlPoint(w), 0))
				if i >= p && j >= p {
					A[i][j] = A[i][j].add(mixedConstant(pqlPoint(new(big.Rat).SetFloat64(d.Precision[i-p][j-p])), 0))
				}
				if endpoint {
					A[i][j] = A[i][j].neg()
				}
				if i == j {
					b := new(big.Rat).Neg(lower)
					if endpoint {
						b = upper
					}
					A[i][j] = A[i][j].add(mixedConstant(pqlPoint(b), 0))
				}
			}
		}
		mixedInverse(t, A)
	}
	g := &numericGraph{fraction: max(minimum, max(fraction, uint(128)))}
	a := generalGraph{g, t}
	width := dim + 1
	inputCount := n*width + q
	entries := make([]*big.Int, inputCount)
	modes := make([]int, q)
	for j, v := range d.Modes {
		k := n*width + j
		modes[j] = pqlGraphInput(g, k, big.NewRat(-1, 8), big.NewRat(1, 8), fixed.ULP(g.fraction))
		entries[k] = roundRat(new(big.Rat).SetFloat64(v), g.fraction)
	}
	A := a.zeros(dim, dim)
	rhs := make([]int, dim)
	for j := range rhs {
		rhs[j] = a.number(0)
	}
	for i := 0; i < n; i++ {
		row := make([]int, dim)
		for j := range row {
			row[j] = pqlGraphInput(g, i*width+j, big.NewRat(-1, 1), big.NewRat(1, 1), new(big.Rat))
		}
		y := pqlGraphInput(g, i*width+dim, big.NewRat(0, 1), big.NewRat(2, 1), new(big.Rat))
		eta := a.number(0)
		for j := 0; j < p; j++ {
			eta = a.add(eta, a.scale(row[j], new(big.Rat).SetFloat64(d.Beta[j])))
		}
		for j := 0; j < q; j++ {
			eta = a.add(eta, a.mul(row[p+j], modes[j]))
		}
		// Exactly one group per factor, or one intercept/slope pair per row.
		eta = a.rangeOf(eta, big.NewRat(-1, 2), big.NewRat(1, 2))
		ex := laplaceUnary(t, g, eta, "exp")
		mu, w := ex, ex
		if d.Family == "binomial" {
			mu = a.mul(ex, g.inverse(a.add(a.number(1), ex), 10))
			mu = a.rangeOf(mu, big.NewRat(1, 4), big.NewRat(3, 4))
			w = a.mul(mu, a.sub(a.number(1), mu))
		}
		w = a.rangeOf(w, lowWeight, highWeight)
		wz := a.add(a.mul(w, eta), a.sub(y, mu))
		for j := range row {
			rhs[j] = a.add(rhs[j], a.mul(row[j], wz))
			for k := 0; k <= j; k++ {
				A[j][k] = a.add(A[j][k], a.mul(w, a.mul(row[j], row[k])))
			}
		}
	}
	for j := range A {
		for k := 0; k < j; k++ {
			A[k][j] = A[j][k]
		}
	}
	for j := 0; j < q; j++ {
		for k := 0; k < q; k++ {
			A[p+j][p+k] = a.add(A[p+j][p+k], g.public(new(big.Rat).SetFloat64(d.Precision[j][k]), g.fraction))
		}
	}
	inv := a.residualInverse(A, lower, upper)
	out := []int{}
	for j := 0; j < p; j++ {
		v := a.number(0)
		for k := range rhs {
			v = a.add(v, a.mul(inv[j][k], rhs[k]))
		}
		out = append(out, v)
	}
	for j := 0; j < p; j++ {
		out = append(out, inv[j][j])
	}
	// Only fixed-effect working results leave. Random blocks, modes and all
	// row-specific working values remain protected throughout this computation.
	t.Logf("general %s %s n=%d p=%d q=%d nodes=%d", d.Family, d.Structure, n, p, q, len(g.nodes))
	if g.err != nil {
		t.Logf("working precision increased after public graph bound failure")
		return generalWorkingAt(t, d, g.fraction+64)
	}
	for _, node := range out {
		if g.bound(node).Error().Cmp(big.NewRat(1, 1000000000)) >= 0 {
			t.Logf("working output bound needs more than %d bits", g.fraction)
			return generalWorkingAt(t, d, g.fraction+64)
		}
	}
	term := make([][]*big.Int, d.Owners)
	for o := range term {
		term[o] = make([]*big.Int, n*width)
		for i := range factors {
			for j := 0; j < width; j++ {
				term[o][i*width+j] = factors[i][j][o]
			}
		}
	}
	bound := pow2(uint(maxColumn.BitLen() + 2))
	chain := cross.NewSyntheticShares(t, d.Owners, 1, bound)
	shares, alpha := chain.Convert(t, [][][]*big.Int{term})
	raw := chain.DealerTotalsForTest(t, shares, alpha, bound)
	if fraction > g.fraction {
		t.Fatal("working encoding needs more precision")
	}
	for i, x := range raw {
		entries[i] = new(big.Int).Lsh(x, g.fraction-fraction)
	}
	values, metrics := generalRun(t, g, entries, out, d.Owners)
	v, bounds := generalOutputBounds(t, g, out, values)
	return map[string]any{"family": d.Family, "structure": d.Structure, "n": n, "p": p, "q": q, "owners": d.Owners, "working_coefficients": v[:p], "working_covariance_diagonal": v[p:], "absolute_error_bounds": bounds, "numerical_certificate_scope": "one penalized working solve, conditional on supplied public covariance and protected modes", "whole_fit_certificate": false, "production_release": false, "guard_integrated": false, "released_group_values": false, "chain": chain.Measurement(), "engine": metrics, "wall_seconds": time.Since(start).Seconds()}
}
func TestGeneralWorkingFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_GENERAL_INPUT")
	if path == "" {
		t.Skip("explicit general working fixture")
	}
	data, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var d generalWorkingData
	if e = decodeDesignFixture(data, &d); e != nil {
		t.Fatal(e)
	}
	result := generalWorking(t, d)
	encoded, e := json.Marshal(result)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(os.Getenv("DSVERT_P5_GENERAL_OUTPUT"), encoded, 0600); e != nil {
		t.Fatal(e)
	}
}
