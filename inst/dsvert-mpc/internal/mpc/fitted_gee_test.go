//go:build dsvert_p5_test

package mpc

// Joint estimating-equation fit. Cluster and wave structure is public, as in
// K. Only global equations, their derivatives, bread and meat are released.
import (
	"encoding/json"
	"fmt"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
	"math"
	"math/big"
	"os"
	"sort"
	"testing"
	"time"
)

type fittedJet struct {
	v int
	d []int
}
type fittedAlgebra struct {
	generalGraph
	dim int
}

func (a fittedAlgebra) constant(v int) fittedJet {
	z := fittedJet{v: v, d: make([]int, a.dim)}
	for i := range z.d {
		z.d[i] = -1
	}
	return z
}
func (a fittedAlgebra) point(v pqlInterval) fittedJet { return a.constant(pqlParameter(a.g, v)) }
func (a fittedAlgebra) num(v int64) fittedJet         { return a.constant(a.number(v)) }
func (a fittedAlgebra) sum(x, y int) int {
	if x < 0 {
		return y
	}
	if y < 0 {
		return x
	}
	return a.add(x, y)
}
func (a fittedAlgebra) prod(x, y int) int {
	if x < 0 || y < 0 {
		return -1
	}
	return a.mul(x, y)
}
func (a fittedAlgebra) plus(x, y fittedJet) fittedJet {
	z := a.constant(a.add(x.v, y.v))
	for j := range z.d {
		z.d[j] = a.sum(x.d[j], y.d[j])
	}
	return z
}
func (a fittedAlgebra) neg(x fittedJet) fittedJet {
	z := a.constant(a.g.neg(x.v))
	for j := range z.d {
		if x.d[j] >= 0 {
			z.d[j] = a.g.neg(x.d[j])
		}
	}
	return z
}
func (a fittedAlgebra) minus(x, y fittedJet) fittedJet { return a.plus(x, a.neg(y)) }
func (a fittedAlgebra) times(x, y fittedJet) fittedJet {
	z := a.constant(a.mul(x.v, y.v))
	for j := range z.d {
		z.d[j] = a.sum(a.prod(x.d[j], y.v), a.prod(x.v, y.d[j]))
	}
	return z
}
func (a fittedAlgebra) dot(x, y []fittedJet) fittedJet {
	if len(x) != len(y) {
		a.t.Fatal("derivative dot-product shape")
	}
	xv, yv := make([]int, len(x)), make([]int, len(y))
	for j := range x {
		xv[j], yv[j] = x[j].v, y[j].v
	}
	z := a.constant(a.generalGraph.dot(xv, yv))
	for k := range z.d {
		xd, yd := []int{}, []int{}
		for j := range x {
			if x[j].d[k] >= 0 {
				xd = append(xd, x[j].d[k])
				yd = append(yd, y[j].v)
			}
			if y[j].d[k] >= 0 {
				xd = append(xd, x[j].v)
				yd = append(yd, y[j].d[k])
			}
		}
		if len(xd) > 0 {
			z.d[k] = a.generalGraph.dot(xd, yd)
		}
	}
	return z
}

func TestFittedDot(t *testing.T) {
	for _, owners := range []int{2, 3} {
		g := &numericGraph{fraction: 192}
		a := fittedAlgebra{generalGraph{g, t}, 2}
		u := a.constant(pqlGraphInput(g, 0, big.NewRat(-1, 1), big.NewRat(1, 1), new(big.Rat)))
		v := a.constant(pqlGraphInput(g, 1, big.NewRat(-1, 1), big.NewRat(1, 1), new(big.Rat)))
		u.d[0], v.d[1] = a.number(1), a.number(1)
		z := a.dot([]fittedJet{u, v}, []fittedJet{v, u})
		r := newOuterSession(t, owners, 192, []*big.Int{roundRat(big.NewRat(3, 8), 192), roundRat(big.NewRat(-1, 4), 192)}, []uint{192, 192})
		_, values, ok := r.evaluate(g, r.inputs(2), nil, []int{z.v, z.d[0], z.d[1]}, nil)
		r.r.Close()
		if !ok {
			t.Fatal("derivative dot fixture")
		}
		for j, want := range []*big.Rat{big.NewRat(-3, 16), big.NewRat(-1, 2), big.NewRat(3, 4)} {
			if values[j].lo.Cmp(want) > 0 || values[j].hi.Cmp(want) < 0 {
				t.Fatal("derivative dot enclosure", j)
			}
		}
	}
}
func (a fittedAlgebra) inverse(x fittedJet) fittedJet {
	v := a.g.inverse(x.v, 12)
	z := a.constant(v)
	v2 := a.g.neg(a.mul(v, v))
	for j := range z.d {
		z.d[j] = a.prod(v2, x.d[j])
	}
	return z
}
func (a fittedAlgebra) fromPublic(x mixedJet) fittedJet {
	z := a.point(x.v)
	for j := range z.d {
		if x.d[j].lo.Sign() != 0 || x.d[j].hi.Sign() != 0 {
			z.d[j] = pqlParameter(a.g, x.d[j])
		}
	}
	return z
}
func (a fittedAlgebra) power(x fittedJet, k int) fittedJet {
	z := a.num(1)
	for j := 0; j < k; j++ {
		z = a.times(z, x)
	}
	return z
}

// A root certificate for nonsymmetric estimating equations. There is no
// covariance interpretation of the joint inverse; sandwich inference below
// uses the beta bread and cluster-score meat separately.
func fittedRoot(t *testing.T, J fixed.Matrix, F []*big.Rat, je, fe, L *big.Rat) map[string]any {
	B := fittedInverse(t, J)
	norm := geeMatrixNorm(B)
	eta := new(big.Rat)
	for _, row := range B {
		v := new(big.Rat)
		for j, c := range row {
			v.Add(v, new(big.Rat).Mul(c, F[j]))
		}
		v.Abs(v)
		if v.Cmp(eta) > 0 {
			eta.Set(v)
		}
	}
	eta.Add(eta, new(big.Rat).Mul(norm, fe))
	radius := new(big.Rat).Mul(big.NewRat(4, 1), eta)
	if radius.Cmp(fixed.ULP(170)) < 0 {
		radius.Set(fixed.ULP(170))
	}
	residual := geeMatrixProduct(B, J)
	for i := range residual {
		for j := range residual {
			residual[i][j].Neg(residual[i][j])
			if i == j {
				residual[i][j].Add(residual[i][j], big.NewRat(1, 1))
			}
		}
	}
	q := new(big.Rat).Add(geeMatrixNorm(residual), new(big.Rat).Mul(norm, new(big.Rat).Add(je, new(big.Rat).Mul(L, radius))))
	if q.Cmp(big.NewRat(1, 1)) >= 0 {
		t.Fatal("joint root cannot certify contraction", toFloat(q))
	}
	distance := new(big.Rat).Quo(eta, new(big.Rat).Sub(big.NewRat(1, 1), q))
	if distance.Cmp(radius) > 0 {
		t.Fatal("joint root leaves ball")
	}
	return map[string]any{"Radius": radius, "Contraction": q, "Coefficient": distance, "Residual": eta, "jacobian_variation": new(big.Rat).Mul(L, radius)}
}

func fittedGEECorrelation(t *testing.T, correlation string, m, p int, theta []*big.Rat) mixedMatrix {
	dim := len(theta)
	R := mixedZeros(m, m, dim)
	pars := make([]mixedJet, dim)
	for j, v := range theta {
		pars[j] = mixedConstant(pqlPoint(v), dim)
		pars[j].d[j] = pqlPoint(big.NewRat(1, 1))
	}
	pair := 0
	for j := 0; j < m; j++ {
		R[j][j] = mixedNumber(1, dim)
		for k := j + 1; k < m; k++ {
			v := pars[p+1]
			if correlation == "ar1" {
				v = mixedNumber(1, dim)
				for l := 0; l < k-j; l++ {
					v = v.mul(pars[p+1])
				}
			}
			if correlation == "unstructured" {
				v = pars[p+1+pair]
			}
			R[j][k], R[k][j] = v, v
			pair++
		}
	}
	// This numerical domain is deliberately explicit, not production admission.
	test := mixedZeros(m, m, 0)
	for j := range test {
		for k := range test {
			test[j][k] = mixedConstant(R[j][k].v, 0)
			if j == k {
				test[j][k] = test[j][k].sub(mixedConstant(pqlPoint(big.NewRat(1, 4)), 0))
			}
		}
	}
	mixedInverse(t, test)
	return R
}

type fittedGEEEvaluation struct {
	g       *numericGraph
	out     []int
	v       []*big.Rat
	metrics map[string]any
	chain   map[string]any
}

func fittedGEEAt(t *testing.T, d generalGEEData, theta []*big.Rat, final bool) fittedGEEEvaluation {
	n, p, m := len(d.Y), len(d.ColumnOwners), 0
	clusters := map[int][]int{}
	seen := map[[2]int]bool{}
	for i, w := range d.Wave {
		m = max(m, w+1)
		key := [2]int{d.Cluster[i], w}
		if seen[key] || w < 0 || d.Cluster[i] < 0 {
			t.Fatal("GEE wave structure")
		}
		seen[key] = true
		clusters[d.Cluster[i]] = append(clusters[d.Cluster[i]], i)
	}
	norm := new(big.Rat)
	for _, v := range theta[:p] {
		norm.Add(norm, new(big.Rat).Abs(v))
	}
	if norm.Cmp(big.NewRat(1, 2)) > 0 {
		t.Fatal("GEE coefficient box")
	}
	if theta[p].Cmp(big.NewRat(1, 4)) < 0 || theta[p].Cmp(big.NewRat(4, 1)) > 0 {
		t.Fatal("GEE dispersion box")
	}
	for _, v := range theta[p+1:] {
		if new(big.Rat).Abs(v).Cmp(big.NewRat(1, 2)) > 0 {
			t.Fatal("GEE correlation box")
		}
	}
	R := fittedGEECorrelation(t, d.Correlation, m, p, theta)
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
					eta.Add(eta, new(big.Rat).Mul(theta[j], new(big.Rat).SetFloat64(x)))
				}
			}
			factors[o][i] = generalLocalExp(t, new(big.Rat).Quo(eta, big.NewRat(2, 1)), f)
		}
	}
	shares, alpha := chain.Convert(t, [][][]*big.Int{factors})
	raw := chain.DealerTotalsForTest(t, shares, alpha, bound)
	g := &numericGraph{fraction: f}
	a := fittedAlgebra{generalGraph{g, t}, len(theta)}
	entries := []*big.Int{}
	input := func(v *big.Int, lo, hi, e *big.Rat) fittedJet {
		k := len(entries)
		entries = append(entries, v)
		return a.constant(pqlGraphInput(g, k, lo, hi, e))
	}
	xt := make([][]fittedJet, n)
	rt := make([]fittedJet, n)
	for i, row := range d.X {
		ex := input(roundRat(new(big.Rat).SetFrac(raw[i], pow2(f*uint(d.Owners))), f), big.NewRat(3, 4), big.NewRat(4, 3), new(big.Rat).Mul(big.NewRat(int64(9*d.Owners+1), 1), fixed.ULP(f)))
		x := make([]fittedJet, p)
		for j, v := range row {
			x[j] = input(roundRat(new(big.Rat).SetFloat64(v), f), big.NewRat(-1, 1), big.NewRat(1, 1), fixed.ULP(f))
			ex.d[j] = a.scale(a.mul(ex.v, x[j].v), big.NewRat(1, 2))
		}
		y := input(roundRat(new(big.Rat).SetFloat64(d.Y[i]), f), big.NewRat(0, 1), big.NewRat(2, 1), fixed.ULP(f))
		rt[i] = a.minus(a.times(y, a.inverse(ex)), ex)
		weightRoot := ex
		if d.Family == "binomial" {
			rt[i] = a.plus(rt[i], a.times(y, ex))
			weightRoot = a.times(ex, a.inverse(a.plus(a.num(1), a.times(ex, ex))))
		}
		xt[i] = make([]fittedJet, p)
		for j := range x {
			xt[i][j] = a.times(weightRoot, x[j])
		}
	}
	scale := a.dot(rt, rt)
	score := make([]fittedJet, p)
	for j := range score {
		score[j] = a.num(0)
	}
	bread, meat := a.zeros(p, p), a.zeros(p, p)
	breadX, breadY := make([][][]int, p), make([][][]int, p)
	clusterScores := make([][]int, p)
	for j := 0; j < p; j++ {
		breadX[j], breadY[j] = make([][]int, p), make([][]int, p)
	}
	pairs := make([][]fittedJet, m)
	pairX, pairY := make([][][]fittedJet, m), make([][][]fittedJet, m)
	counts := make([][]int, m)
	for j := range pairs {
		pairs[j] = make([]fittedJet, m)
		pairX[j], pairY[j] = make([][]fittedJet, m), make([][]fittedJet, m)
		counts[j] = make([]int, m)
		for k := range pairs[j] {
			pairs[j][k] = a.num(0)
		}
	}
	keys := []int{}
	for k := range clusters {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	inverseCache := map[string]mixedMatrix{}
	for _, key := range keys {
		rows := clusters[key]
		pattern := ""
		for _, i := range rows {
			pattern += fmt.Sprint(d.Wave[i], ",")
		}
		inverse, ok := inverseCache[pattern]
		if !ok {
			sub := mixedZeros(len(rows), len(rows), a.dim)
			for j, i := range rows {
				for k, l := range rows {
					sub[j][k] = R[d.Wave[i]][d.Wave[l]]
				}
			}
			inverse, _ = mixedInverse(t, sub)
			inverseCache[pattern] = inverse
		}
		U := make([]fittedJet, p)
		vr := make([]fittedJet, len(rows))
		// Form R^-1 r once per row, retaining product precision until each sum.
		for j, i := range rows {
			weights, residuals := make([]fittedJet, len(rows)), make([]fittedJet, len(rows))
			for k, l := range rows {
				weights[k], residuals[k] = a.fromPublic(inverse[j][k]), rt[l]
			}
			vr[j] = a.dot(weights, residuals)
			if final {
				for k, l := range rows {
					c := pqlParameter(g, inverse[j][k].v)
					for b := 0; b < p; b++ {
						for e := 0; e <= b; e++ {
							breadX[b][e] = append(breadX[b][e], c)
							breadY[b][e] = append(breadY[b][e], a.mul(xt[i][b].v, xt[l][e].v))
						}
					}
				}
			}
			for k := j + 1; k < len(rows); k++ {
				l := rows[k]
				w, v := d.Wave[i], d.Wave[l]
				if w > v {
					w, v = v, w
				}
				pairX[w][v] = append(pairX[w][v], rt[i])
				pairY[w][v] = append(pairY[w][v], rt[l])
				counts[w][v]++
			}
		}
		for j := range U {
			x := make([]fittedJet, len(rows))
			for k, i := range rows {
				x[k] = xt[i][j]
			}
			U[j] = a.dot(x, vr)
		}
		for j := range U {
			score[j] = a.plus(score[j], U[j])
			if final {
				clusterScores[j] = append(clusterScores[j], U[j].v)
			}
		}
	}
	for j := 0; j < m; j++ {
		for k := j + 1; k < m; k++ {
			pairs[j][k] = a.dot(pairX[j][k], pairY[j][k])
		}
	}
	if final {
		for j := 0; j < p; j++ {
			for k := 0; k <= j; k++ {
				bread[j][k] = a.generalGraph.dot(breadX[j][k], breadY[j][k])
				meat[j][k] = a.generalGraph.dot(clusterScores[j], clusterScores[k])
			}
		}
	}
	pars := make([]fittedJet, len(theta))
	for j, v := range theta {
		pars[j] = a.point(pqlPoint(v))
		pars[j].d[j] = a.number(1)
	}
	eq := make([]fittedJet, len(theta))
	for j := range eq {
		eq[j] = a.num(0)
	}
	for j := 0; j < p; j++ {
		eq[j] = a.neg(score[j])
	}
	eq[p] = a.minus(a.times(a.num(int64(n)), pars[p]), scale)
	pair := 0
	for j := 0; j < m; j++ {
		for k := j + 1; k < m; k++ {
			index := p + 1
			rho := pars[index]
			derivative := a.num(1)
			if d.Correlation == "unstructured" {
				index += pair
				rho = pars[index]
			}
			if d.Correlation == "ar1" {
				rho = a.power(pars[index], k-j)
				derivative = a.times(a.num(int64(k-j)), a.power(pars[index], k-j-1))
			}
			residual := a.minus(a.times(a.num(int64(counts[j][k])), a.times(pars[p], rho)), pairs[j][k])
			eq[index] = a.plus(eq[index], a.times(derivative, residual))
			pair++
		}
	}
	out := []int{}
	for _, v := range eq {
		out = append(out, v.v)
	}
	for _, v := range eq {
		for _, node := range v.d {
			if node < 0 {
				node = a.number(0)
			}
			out = append(out, node)
		}
	}
	if final {
		for _, matrix := range [][][]int{bread, meat} {
			for j := range matrix {
				for k := range matrix[j] {
					node := matrix[j][k]
					if k > j {
						node = matrix[k][j]
					}
					out = append(out, node)
				}
			}
		}
	}
	// Discard derivative nodes unused by the released equations. It does not
	// change the arithmetic graph, error accounting, or protocol operations.
	g, out = fittedPrune(g, out)
	t.Logf("GEE joint %s %s final=%v nodes=%d", d.Family, d.Correlation, final, len(g.nodes))
	v, metrics := generalRun(t, g, entries, out, d.Owners)
	return fittedGEEEvaluation{g, out, v, metrics, chain.Measurement()}
}

// Tests-only reachability and common-expression elimination. Reusing an
// already computed value does not reuse preprocessing material. The error
// analysis uses absolute bounds and does not assume independent rounding.
func fittedPrune(g *numericGraph, out []int) (*numericGraph, []int) {
	used := make([]bool, len(g.nodes))
	var visit func(int)
	visit = func(i int) {
		if used[i] {
			return
		}
		used[i] = true
		n := g.nodes[i]
		if n.op != "input" && n.op != "constant" {
			visit(n.a)
		}
		if n.op == "add" || n.op == "mul" {
			visit(n.b)
		}
	}
	for _, i := range out {
		visit(i)
	}
	h := &numericGraph{fraction: g.fraction, err: g.err}
	mapping := make([]int, len(g.nodes))
	type expression struct {
		op                            string
		a, b                          int
		k, drop, fraction             uint
		constant, lower, upper, error string
	}
	seen := make(map[expression]int)
	for i, n := range g.nodes {
		if !used[i] {
			continue
		}
		if n.op != "input" && n.op != "constant" {
			n.a = mapping[n.a]
		}
		if n.op == "add" || n.op == "mul" {
			n.b = mapping[n.b]
		}
		if (n.op == "add" || n.op == "mul") && n.a > n.b {
			n.a, n.b = n.b, n.a
		}
		lo, hi := n.bound.Range()
		key := expression{op: n.op, a: n.a, b: n.b, k: n.k, drop: n.drop, fraction: n.bound.Fraction(), lower: lo.RatString(), upper: hi.RatString(), error: n.bound.Error().RatString()}
		if n.constant != nil {
			key.constant = n.constant.String()
		}
		if previous, ok := seen[key]; ok {
			mapping[i] = previous
		} else {
			mapping[i] = h.node(n)
			seen[key] = mapping[i]
		}
	}
	result := make([]int, len(out))
	for i, v := range out {
		result[i] = mapping[v]
	}
	return h, result
}

func fittedGEERun(t *testing.T, d generalGEEData) map[string]any {
	start := time.Now()
	n, p, m := len(d.Y), len(d.ColumnOwners), 0
	if n < 100 || n > 500 || p < 1 || d.Owners < 2 || d.Owners > 3 || len(d.X) != n || len(d.Cluster) != n || len(d.Wave) != n || (d.Family != "binomial" && d.Family != "poisson") {
		t.Fatal("fitted GEE shape")
	}
	if d.Correlation != "exchangeable" && d.Correlation != "ar1" && d.Correlation != "unstructured" {
		t.Fatal("fitted GEE correlation")
	}
	for _, o := range d.ColumnOwners {
		if o < 0 || o >= d.Owners {
			t.Fatal("fitted GEE column owner")
		}
	}
	for i, row := range d.X {
		if len(row) != p || math.IsNaN(d.Y[i]) || math.IsInf(d.Y[i], 0) || d.Y[i] != math.Trunc(d.Y[i]) || d.Y[i] < 0 || d.Y[i] > 2 || (d.Family == "binomial" && d.Y[i] > 1) {
			t.Fatal("fitted GEE row")
		}
		for _, x := range row {
			if math.IsNaN(x) || math.IsInf(x, 0) || math.Abs(x) > 1 {
				t.Fatal("fitted GEE covariate")
			}
		}
		m = max(m, d.Wave[i]+1)
	}
	q := 1
	if d.Correlation == "unstructured" {
		q = m * (m - 1) / 2
	}
	dim := p + 1 + q
	theta := make([]*big.Rat, dim)
	for j := range theta {
		theta[j] = new(big.Rat)
	}
	theta[p].SetInt64(1)
	trace := []map[string]any{}
	var ev fittedGEEEvaluation
	var J fixed.Matrix
	totalBytes, totalRounds := int64(0), int64(0)
	computeFinal := false
	for pass := 0; pass < 15; pass++ {
		ev = fittedGEEAt(t, d, theta, computeFinal)
		trace = append(trace, ev.metrics)
		totalBytes += ev.chain["serialized_payload_bytes"].(int64)
		totalRounds += int64(ev.chain["scheduled_rounds"].(int))
		J = make(fixed.Matrix, dim)
		for j := range J {
			J[j] = ev.v[dim+j*dim : dim+(j+1)*dim]
		}
		B := fittedInverse(t, J)
		step := make([]*big.Rat, dim)
		size := 0.0
		for j := range step {
			step[j] = new(big.Rat)
			for k, c := range B[j] {
				step[j].Add(step[j], new(big.Rat).Mul(c, ev.v[k]))
			}
			size = math.Max(size, math.Abs(toFloat(step[j])))
		}
		t.Logf("GEE joint pass=%d step=%g elapsed=%g", pass, size, time.Since(start).Seconds())
		if size < 1e-16 && computeFinal {
			if result, pass := fittedGEEFinish(t, d, theta, ev, J, trace, start, totalBytes, totalRounds); pass {
				return result
			}
		}
		if size < 1e-8 {
			computeFinal = true
		}
		for size > .4 {
			for j := range step {
				step[j].Quo(step[j], big.NewRat(2, 1))
			}
			size /= 2
		}
		for j := range theta {
			theta[j].Sub(theta[j], step[j])
			theta[j].SetFrac(roundRat(theta[j], 192), pow2(192))
		}
	}
	t.Fatal("GEE joint optimizer did not reach a complete fit certificate")
	return nil
}
func fittedGEEFinish(t *testing.T, d generalGEEData, theta []*big.Rat, ev fittedGEEEvaluation, J fixed.Matrix, trace []map[string]any, start time.Time, totalBytes, totalRounds int64) (map[string]any, bool) {
	n, p, m, dim := len(d.Y), len(d.ColumnOwners), 0, len(theta)
	for _, v := range d.Wave {
		m = max(m, v+1)
	}
	q := dim - p - 1
	je, fe := new(big.Rat), new(big.Rat)
	for j := 0; j < dim; j++ {
		row := new(big.Rat)
		for k := 0; k < dim; k++ {
			row.Add(row, ev.g.bound(ev.out[dim+j*dim+k]).Error())
		}
		if row.Cmp(je) > 0 {
			je.Set(row)
		}
		if ev.g.bound(ev.out[j]).Error().Cmp(fe) > 0 {
			fe.Set(ev.g.bound(ev.out[j]).Error())
		}
	}
	// For |eta|<=1/2, phi in [1/4,4], |alpha|<=1/2, m<=n,
	// R>=I/4: the differential envelope in p5-l-numerics.md bounds both
	// the joint Jacobian variation and each bread/meat first derivative.
	// Sum the explicit Jacobian and sandwich differential envelopes.
	jacobian := new(big.Int).Mul(pow2(25), big.NewInt(int64(n*dim*dim)))
	jacobian.Mul(jacobian, new(big.Int).Exp(big.NewInt(int64(m)), big.NewInt(6), nil))
	sandwich := new(big.Int).Mul(pow2(21), big.NewInt(int64(n*dim)))
	sandwich.Mul(sandwich, new(big.Int).Exp(big.NewInt(int64(m)), big.NewInt(8), nil))
	L := new(big.Rat).SetInt(new(big.Int).Add(jacobian, sandwich))
	root := fittedRoot(t, J, ev.v[:dim], je, fe, L)
	r := root["Coefficient"].(*big.Rat)
	radius := root["Radius"].(*big.Rat)
	margin := new(big.Rat).Mul(big.NewRat(int64(dim), 1), radius)
	if new(big.Rat).Mul(big.NewRat(int64(8*m*dim), 1), radius).Cmp(big.NewRat(1, 8)) >= 0 {
		t.Fatal("GEE root correlation spectral ball")
	}
	betaNorm := new(big.Rat)
	for _, v := range theta[:p] {
		betaNorm.Add(betaNorm, new(big.Rat).Abs(v))
	}
	if new(big.Rat).Add(betaNorm, margin).Cmp(big.NewRat(1, 2)) >= 0 {
		t.Fatal("GEE root coefficient ball")
	}
	if new(big.Rat).Sub(theta[p], radius).Cmp(big.NewRat(1, 4)) <= 0 || new(big.Rat).Add(theta[p], radius).Cmp(big.NewRat(4, 1)) >= 0 {
		t.Fatal("GEE root dispersion ball")
	}
	for _, v := range theta[p+1:] {
		if new(big.Rat).Add(new(big.Rat).Abs(v), radius).Cmp(big.NewRat(1, 2)) >= 0 {
			t.Fatal("GEE root correlation ball")
		}
	}
	off := dim + dim*dim
	matrices := make([]mixedMatrix, 2)
	for k := 0; k < 2; k++ {
		matrices[k] = mixedZeros(p, p, 0)
		for i := 0; i < p; i++ {
			for j := 0; j < p; j++ {
				ix := off + k*p*p + i*p + j
				e := new(big.Rat).Add(ev.g.bound(ev.out[ix]).Error(), new(big.Rat).Mul(L, r))
				matrices[k][i][j] = mixedConstant(pqlAround(ev.v[ix], e), 0)
			}
		}
	}
	inv, _ := mixedInverse(t, matrices[0])
	cov := mixedProduct(inv, mixedProduct(matrices[1], inv))
	coeff, se := make([]float64, p), make([]float64, p)
	ce, see := new(big.Rat).Set(r), new(big.Rat)
	for j := 0; j < p; j++ {
		coeff[j] = toFloat(theta[j])
		ce.Add(ce, new(big.Rat).Abs(new(big.Rat).Sub(theta[j], new(big.Rat).SetFloat64(coeff[j]))))
		v := cov[j][j].v
		se[j] = math.Sqrt(toFloat(v.center()))
		z := new(big.Rat).SetFloat64(se[j])
		if v.lo.Sign() <= 0 || z.Sign() <= 0 {
			t.Fatal("GEE sandwich variance")
		}
		e := new(big.Rat).Quo(v.errorAt(new(big.Rat).Mul(z, z)), z)
		if e.Cmp(see) > 0 {
			see.Set(e)
		}
	}
	corr := make([]float64, q)
	for j := range corr {
		corr[j] = toFloat(theta[p+1+j])
		ce.Add(ce, new(big.Rat).Abs(new(big.Rat).Sub(theta[p+1+j], new(big.Rat).SetFloat64(corr[j]))))
	}
	phi := toFloat(theta[p])
	ce.Add(ce, new(big.Rat).Abs(new(big.Rat).Sub(theta[p], new(big.Rat).SetFloat64(phi))))
	components := map[string]fixed.ErrorComponent{}
	for _, name := range []string{"input-quantization", "local-factor-evaluation", "chain-reduction", "mpc-arithmetic", "approximation", "release-conversion"} {
		components[name] = fixed.ErrorComponent{Coefficient: new(big.Rat), StandardError: new(big.Rat), Objective: new(big.Rat)}
	}
	components["solver-conditioning"] = fixed.ErrorComponent{Coefficient: ce, StandardError: see, Objective: new(big.Rat)}
	cert, e := fixed.Assemble(components, new(big.Rat))
	if e != nil || !cert.Complete || !cert.Pass {
		t.Logf("GEE needs another step: coefficient bound=%g SE bound=%g", toFloat(ce), toFloat(see))
		return nil, false
	}
	return map[string]any{"family": d.Family, "correlation": d.Correlation, "n": n, "p": p, "owners": d.Owners, "coefficients": coeff, "alpha": corr, "scale": phi, "se": se, "loglik": nil, "objective_defined": false, "certificate": cert, "root_certificate": root, "whole_fit_certificate": true, "production_release": false, "guard_integrated": false, "released_cluster_values": false, "public_structure": true, "entry": "unchanged test dealer", "iterations": trace, "chain": map[string]any{"serialized_payload_bytes": totalBytes, "scheduled_rounds": totalRounds}, "wall_seconds": time.Since(start).Seconds()}, true
}
func TestFittedGEEFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_FITTED_GEE_INPUT")
	if path == "" {
		t.Skip("explicit fitted GEE fixture")
	}
	data, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var d generalGEEData
	if e = decodeDesignFixture(data, &d); e != nil {
		t.Fatal(e)
	}
	r := fittedGEERun(t, d)
	b, e := json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(os.Getenv("DSVERT_P5_FITTED_GEE_OUTPUT"), b, 0600); e != nil {
		t.Fatal(e)
	}
}

func TestFittedCommonExpressions(t *testing.T) {
	g := &numericGraph{fraction: 64}
	a := generalGraph{g, t}
	x := pqlGraphInput(g, 0, big.NewRat(-1, 1), big.NewRat(1, 1), new(big.Rat))
	y := pqlGraphInput(g, 1, big.NewRat(-1, 1), big.NewRat(1, 1), new(big.Rat))
	v := a.add(a.mul(x, y), a.mul(y, x))
	h, out := fittedPrune(g, []int{v})
	if len(h.nodes) >= len(g.nodes) {
		t.Fatal("common products were not reused")
	}
	for _, owners := range []int{2, 3} {
		got, _ := generalRun(t, h, []*big.Int{pow2(61), pow2(62)}, out, owners)
		if new(big.Rat).Abs(new(big.Rat).Sub(got[0], big.NewRat(1, 16))).Cmp(h.bound(out[0]).Error()) > 0 {
			t.Fatal("common expression numerical result")
		}
	}
}

// Small released estimating-equation matrices are inverted exactly. A binary64
// inverse would unnecessarily reduce late Newton steps to linear convergence.
func fittedInverse(t *testing.T, A fixed.Matrix) fixed.Matrix {
	n := len(A)
	rows := make(fixed.Matrix, n)
	for i := range rows {
		rows[i] = make([]*big.Rat, 2*n)
		for j := range rows[i] {
			rows[i][j] = new(big.Rat)
			if j < n {
				rows[i][j].Set(A[i][j])
			}
		}
		rows[i][n+i].SetInt64(1)
	}
	for j := 0; j < n; j++ {
		pivot := j
		for i := j + 1; i < n; i++ {
			if new(big.Rat).Abs(rows[i][j]).Cmp(new(big.Rat).Abs(rows[pivot][j])) > 0 {
				pivot = i
			}
		}
		if rows[pivot][j].Sign() == 0 {
			t.Fatal("singular released estimating-equation matrix")
		}
		rows[j], rows[pivot] = rows[pivot], rows[j]
		d := new(big.Rat).Set(rows[j][j])
		for k := range rows[j] {
			rows[j][k].Quo(rows[j][k], d)
		}
		for i := range rows {
			if i != j {
				d := new(big.Rat).Set(rows[i][j])
				for k := range rows[i] {
					rows[i][k].Sub(rows[i][k], new(big.Rat).Mul(d, rows[j][k]))
				}
			}
		}
	}
	out := make(fixed.Matrix, n)
	for i := range out {
		out[i] = rows[i][n:]
	}
	return out
}
