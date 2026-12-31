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

type outerMixedData struct {
	mixedDesign
	Family, Kind string
	Repeat       int
}
type outerMixed struct {
	d                              outerMixedData
	n, p, q, na, nb, blocks, width int
	fraction, inputFraction        uint
	entries                        []*big.Int
	chain                          map[string]any
}

func outerPrepare(t *testing.T, d outerMixedData, f uint) outerMixed {
	n, p := len(d.Y), len(d.ColumnOwners)
	na, nb := 0, 0
	if n < 100 || n > 500 || p < 1 || d.Owners < 2 || d.Owners > 3 || len(d.X) != n || len(d.A) != n || (d.Family != "binomial" && d.Family != "poisson") || d.Repeat < 1 || n%d.Repeat != 0 {
		t.Fatal("outer mixed fixture shape")
	}
	for i, y := range d.Y {
		if math.IsNaN(y) || math.IsInf(y, 0) || y != math.Trunc(y) || y < 0 || y > 2 || d.Family == "binomial" && y > 1 || len(d.X[i]) != p || d.A[i] < 0 {
			t.Fatal("outer mixed row")
		}
		for _, x := range d.X[i] {
			if math.IsNaN(x) || math.IsInf(x, 0) || math.Abs(x) > 1 {
				t.Fatal("outer covariate band")
			}
		}
		na = max(na, d.A[i]+1)
		if d.Structure == "crossed" {
			if len(d.B) != n || d.B[i] < 0 {
				t.Fatal("outer mixed crossing")
			}
			nb = max(nb, d.B[i]+1)
		}
	}
	if d.Structure != "slope" && d.Structure != "crossed" {
		t.Fatal("outer mixed structure")
	}
	if d.Structure == "slope" && len(d.Slope) != n {
		t.Fatal("outer slope")
	}
	for _, x := range d.Slope {
		if math.IsNaN(x) || math.IsInf(x, 0) || math.Abs(x) > 1 {
			t.Fatal("outer random-slope band")
		}
	}
	q := na + nb
	if d.Structure == "slope" {
		q = 2 * na
	}
	width := p + q + 2
	blocks := n / d.Repeat
	for _, o := range append(append([]int(nil), d.ColumnOwners...), d.YOwner, d.AOwner, d.BOwner, d.SlopeOwner) {
		if o < 0 || o >= d.Owners {
			t.Fatal("outer owner")
		}
	}
	if d.Kind == "pql" {
		gram := mixedZeros(p, p, 0)
		for _, row := range d.X {
			for j, x := range row {
				for k, y := range row {
					gram[j][k] = gram[j][k].add(mixedConstant(pqlPoint(new(big.Rat).Mul(new(big.Rat).SetFloat64(x), new(big.Rat).SetFloat64(y))), 0))
				}
			}
		}
		for j := range gram {
			gram[j][j] = gram[j][j].sub(mixedConstant(pqlPoint(big.NewRat(int64(n), 16)), 0))
		}
		mixedInverse(t, gram)
		within := new(big.Rat)
		for b := 0; b < n/d.Repeat; b++ {
			sum, sum2 := new(big.Rat), new(big.Rat)
			for i := b * d.Repeat; i < (b+1)*d.Repeat; i++ {
				y := new(big.Rat).SetFloat64(d.Y[i])
				sum.Add(sum, y)
				sum2.Add(sum2, new(big.Rat).Mul(y, y))
			}
			within.Add(within, new(big.Rat).Sub(sum2, new(big.Rat).Quo(new(big.Rat).Mul(sum, sum), big.NewRat(int64(d.Repeat), 1))))
		}
		minimum := big.NewRat(int64(n), 256)
		if d.Family == "poisson" {
			minimum = big.NewRat(int64(n), 4)
		}
		if within.Cmp(minimum) <= 0 {
			t.Fatal("PQL within-template residual lower bound")
		}
	}
	factors, fraction, maxColumn := mixedDesignFactors(t, d.mixedDesign, p, na, nb)
	// Repetition is an explicit synthetic design assertion. Every block's row
	// factors are identical, but remain private; their numeric values do not
	// determine the schedule. Repeat=1 is the general rowwise compiler.
	for i := range factors {
		for j := 0; j < p+q; j++ {
			for o := 0; o < d.Owners; o++ {
				if factors[i][j][o].Cmp(factors[(i/d.Repeat)*d.Repeat][j][o]) != 0 {
					t.Fatal("declared design replication differs")
				}
			}
		}
	}
	term := make([][]*big.Int, d.Owners)
	for o := range term {
		term[o] = make([]*big.Int, n*(p+q+1))
		for i := range factors {
			for j := 0; j < p+q+1; j++ {
				term[o][i*(p+q+1)+j] = factors[i][j][o]
			}
		}
	}
	bound := pow2(uint(maxColumn.BitLen() + 2))
	chain := cross.NewSyntheticShares(t, d.Owners, 1, bound)
	shares, alpha := chain.Convert(t, [][][]*big.Int{term})
	raw := chain.DealerTotalsForTest(t, shares, alpha, bound)
	if fraction > f {
		t.Fatal("outer input precision")
	}
	entries := make([]*big.Int, blocks*width)
	for b := 0; b < blocks; b++ {
		for j := 0; j < p+q; j++ {
			entries[b*width+j] = new(big.Int).Set(raw[b*d.Repeat*(p+q+1)+j])
		}
		sum, sum2 := new(big.Int), new(big.Int)
		for i := b * d.Repeat; i < (b+1)*d.Repeat; i++ {
			y := raw[i*(p+q+1)+p+q]
			sum.Add(sum, y)
			sum2.Add(sum2, new(big.Int).Mul(y, y))
		}
		entries[b*width+p+q] = new(big.Int).Set(sum)
		if 2*fraction > f {
			t.Fatal("outer squared response precision")
		}
		entries[b*width+p+q+1] = new(big.Int).Set(sum2)
	}
	return outerMixed{d, n, p, q, na, nb, blocks, width, f, fraction, entries, chain.Measurement()}
}
func outerExp(t *testing.T, g *numericGraph, x int) int {
	a := generalGraph{g, t}
	lo, hi := g.bound(x).Range()
	b := new(big.Rat).Abs(lo)
	if hi.Cmp(b) > 0 {
		b.Set(hi)
	}
	power := max(0, ceilLog2(b))
	y := laplaceUnary(t, g, g.shift(x, power), "exp")
	for j := 0; j < power; j++ {
		y = a.mul(y, y)
	}
	return y
}

// A fixed public seed in zero-predictor working-variance units. It depends
// only on the link: w(0)=1/4 for binomial and 1 for Poisson. No R estimate,
// observed response moment or private covariance initializes the optimizer.
func (m outerMixed) covarianceStart() *big.Rat {
	if m.d.Family == "binomial" {
		return big.NewRat(1, 4)
	}
	return big.NewRat(1, 16)
}
func (m outerMixed) inputFractions() []uint {
	out := make([]uint, len(m.entries))
	for j := range out {
		out[j] = m.inputFraction
		if j%m.width == m.width-1 {
			out[j] *= 2
		}
	}
	return out
}
func (m outerMixed) inputNode(g *numericGraph, index int, lo, hi, error *big.Rat) int {
	f := m.inputFraction
	if index%m.width == m.width-1 {
		f *= 2
	}
	b, _ := fixed.New(lo, hi, error, f)
	return g.node(numericNode{op: "input", a: index, bound: b})
}
func (m outerMixed) inputs(g *numericGraph) ([][]int, []int, []int) {
	rows := make([][]int, m.blocks)
	ys, y2 := make([]int, m.blocks), make([]int, m.blocks)
	for b := range rows {
		rows[b] = make([]int, m.p+m.q)
		for j := range rows[b] {
			rows[b][j] = m.inputNode(g, b*m.width+j, big.NewRat(-1, 1), big.NewRat(1, 1), new(big.Rat))
		}
		ys[b] = m.inputNode(g, b*m.width+m.p+m.q, big.NewRat(0, 1), big.NewRat(int64(2*m.d.Repeat), 1), new(big.Rat))
		y2[b] = m.inputNode(g, b*m.width+m.p+m.q+1, big.NewRat(0, 1), big.NewRat(int64(4*m.d.Repeat), 1), new(big.Rat))
	}
	return rows, ys, y2
}
func (m outerMixed) modeGraph(t *testing.T, beta, theta []pqlInterval, modeErrors []*big.Rat, residual bool) (*numericGraph, []int, []outerCondition) {
	g := &numericGraph{fraction: m.fraction}
	a := generalGraph{g, t}
	rows, ys, _ := m.inputs(g)
	modes := make([]int, m.q)
	for j := range modes {
		modes[j] = pqlGraphInput(g, len(m.entries)+j, big.NewRat(-1, 1), big.NewRat(1, 1), modeErrors[j])
	}
	P, _ := m.precision(t, theta, 0)
	H := a.zeros(m.q, m.q)
	score := make([]int, m.q)
	for j := range H {
		score[j] = a.number(0)
		for k := range H {
			H[j][k] = outerParameter(g, P[j][k].v)
			score[j] = a.sub(score[j], a.mul(H[j][k], modes[k]))
		}
	}
	for b, row := range rows {
		eta := a.number(0)
		for j := 0; j < m.p; j++ {
			eta = a.add(eta, a.mul(row[j], outerParameter(g, beta[j])))
		}
		for j := range modes {
			eta = a.add(eta, a.mul(row[m.p+j], modes[j]))
		}
		eta = a.rangeOf(eta, big.NewRat(-5, 2), big.NewRat(5, 2))
		ex := outerExp(t, g, eta)
		mu, w := ex, ex
		if m.d.Family == "binomial" {
			mu = a.mul(ex, outerReciprocal(g, a.add(a.number(1), ex)))
			mu = a.rangeOf(mu, big.NewRat(1, 16), big.NewRat(15, 16))
			w = a.mul(mu, a.sub(a.number(1), mu))
			w = a.rangeOf(w, big.NewRat(1, 32), big.NewRat(1, 4))
		} else {
			w = a.rangeOf(w, big.NewRat(1, 16), big.NewRat(16, 1))
		}
		delta := a.sub(ys[b], a.scale(mu, big.NewRat(int64(m.d.Repeat), 1)))
		for j := range H {
			score[j] = a.add(score[j], a.mul(row[m.p+j], delta))
			for k := 0; k <= j; k++ {
				H[j][k] = a.add(H[j][k], a.scale(a.mul(w, a.mul(row[m.p+j], row[m.p+k])), big.NewRat(int64(m.d.Repeat), 1)))
			}
		}
	}
	for j := range H {
		for k := 0; k < j; k++ {
			H[k][j] = H[j][k]
		}
	}
	if residual {
		norm := a.number(0)
		for _, v := range score {
			norm = a.add(norm, a.mul(v, v))
		}
		conditions := []outerCondition{{norm, nil, fixed.ULP(330)}}
		for _, v := range modes {
			conditions = append(conditions, outerCondition{v, big.NewRat(-7, 8), big.NewRat(7, 8)})
		}
		return g, []int{norm}, conditions
	}
	jet := outerAlgebra{a}
	HJ := jet.zeros(m.q, m.q)
	for j := range HJ {
		for k := range HJ[j] {
			HJ[j][k] = jet.constant(H[j][k])
		}
	}
	IJ, _ := m.conditionalInverse(jet, HJ, false, m.covarianceUpper(theta))
	inv := a.zeros(m.q, m.q)
	for j := range inv {
		for k := range inv[j] {
			inv[j][k] = IJ[j][k].v
		}
	}
	out := make([]int, m.q)
	for j := range out {
		out[j] = modes[j]
		for k := range score {
			out[j] = a.add(out[j], a.mul(inv[j][k], score[k]))
		}
	}
	// A two-coordinate block norm certifies both random-slope coordinates;
	// crossed coordinates use singleton blocks. Only the conjunction is opened.
	groups := m.q
	if m.d.Structure == "slope" {
		groups = m.q / 2
	}
	domain := make([]int, groups)
	for j := range domain {
		domain[j] = a.number(0)
		start, end := j, j+1
		if m.d.Structure == "slope" {
			start, end = 2*j, 2*j+2
		}
		for k := start; k < end; k++ {
			domain[j] = a.add(domain[j], a.mul(out[k], out[k]))
		}
	}
	out = append(out, score...)
	pruned, remapped := fittedPrune(g, append(append([]int(nil), out...), domain...))
	conditions := make([]outerCondition, groups)
	for j := range conditions {
		conditions[j] = outerCondition{remapped[len(out)+j], nil, big.NewRat(49, 64)}
	}
	return pruned, remapped[:len(out)], conditions
}
func (m outerMixed) solveModes(t *testing.T, r *outerSession, beta, theta []pqlInterval, seed ...[][]value) ([][]value, []*big.Rat, int) {
	return m.solveModesAt(t, r, beta, theta, 400, seed...)
}
func (m outerMixed) solveModesAt(t *testing.T, r *outerSession, beta, theta []pqlInterval, target uint, seed ...[][]value) ([][]value, []*big.Rat, int) {
	base := r.inputs(len(m.entries))
	modes := make([][]value, len(base))
	errs := make([]*big.Rat, m.q)
	for j := range errs {
		errs[j] = new(big.Rat)
	}
	if len(seed) > 0 && seed[0] != nil {
		modes = seed[0]
	} else {
		for o, s := range r.r.sessions {
			modes[o] = make([]value, m.q)
			for j := range modes[o] {
				modes[o][j] = s.public(new(big.Int))
			}
		}
	}
	for pass := 0; pass < 12; pass++ {
		g, out, conditions := m.modeGraph(t, beta, theta, errs, false)
		t.Logf("conditional mode pass=%d nodes=%d", pass, len(g.nodes))
		inputs := make([][]value, len(base))
		for o := range base {
			inputs[o] = append(append([]value(nil), base[o]...), modes[o]...)
		}
		next, _, ok := r.evaluate(g, inputs, out, nil, conditions)
		if !ok {
			t.Fatal("protected conditional mode left its numerical box")
		}
		testInputs := make([][]value, len(base))
		for o := range testInputs {
			testInputs[o] = next[o][m.q:]
		}
		converged := false
		previous := 0
		for _, bits := range []uint{80, 200, 300, 360, 400} {
			if bits > target {
				break
			}
			check := &numericGraph{fraction: m.fraction}
			norm := check.public(new(big.Rat), 2*m.fraction)
			for j := 0; j < m.q; j++ {
				node := out[m.q+j]
				lo, hi := g.bound(node).Range()
				if previous > 0 {
					hi = fixed.ULP(uint(previous))
					lo = new(big.Rat).Neg(hi)
				}
				v := pqlGraphInput(check, j, lo, hi, g.bound(node).Error())
				norm = laplaceCompress(check, check.add(norm, check.mul(v, v)))
			}
			// Keep the square at 2f bits. A truncation to f bits would erase the
			// small residual being certified. The existing product is exact here.
			if check.bound(norm).Error().Cmp(new(big.Rat).Quo(fixed.ULP(bits), big.NewRat(4, 1))) >= 0 {
				t.Fatal("conditional residual needs greater numerical precision", bits, toFloat(check.bound(norm).Error()))
			}
			_, _, ok = r.evaluate(check, testInputs, nil, nil, []outerCondition{{norm, nil, fixed.ULP(bits)}})
			if !ok {
				break
			}
			previous = int(bits / 2)
			converged = bits == target
		}
		for o := range next {
			clearValues(next[o][m.q:])
		}
		if converged {
			for o := range next {
				clearValues(next[o][:m.q])
			}
			for j := range errs {
				errs[j] = fixed.ULP(target/2 + 1)
			}
			return modes, errs, pass + 1
		}
		for o := range modes {
			clearValues(modes[o])
			modes[o] = next[o][:m.q]
		}
		// These are exact represented iterates. The independent final residual
		// accounts for all errors relative to the conditional likelihood root.
	}
	t.Fatal("protected conditional mode convergence was not certified")
	return nil, nil, 0
}
func TestOuterModesFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_OUTER_MODES_INPUT")
	if path == "" {
		t.Skip("explicit protected general conditional-mode fixture")
	}
	data, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var d outerMixedData
	if e = decodeDesignFixture(data, &d); e != nil {
		t.Fatal(e)
	}
	start := time.Now()
	m := outerPrepare(t, d, 256)
	r := newOuterSession(t, d.Owners, m.fraction, m.entries, m.inputFractions())
	defer r.r.Close()
	beta := make([]pqlInterval, m.p)
	for j := range beta {
		beta[j] = pqlPoint(big.NewRat(0, 1))
	}
	theta := []pqlInterval{pqlPoint(big.NewRat(1, 8)), pqlPoint(big.NewRat(1, 8))}
	if d.Structure == "slope" {
		theta = append(theta, pqlPoint(big.NewRat(1, 32)))
	}
	modes, _, passes := m.solveModes(t, r, beta, theta)
	for _, v := range modes {
		clearValues(v)
	}
	result := map[string]any{"family": d.Family, "structure": d.Structure, "owners": d.Owners, "n": m.n, "conditional_mode_certificate": true, "mode_l2_error_bound": fixed.ULP(201), "passes": passes, "whole_fit_certificate": false, "production_release": false, "released_group_values": false, "chain": m.chain, "engine_peer_bytes": r.r.count.Bytes, "engine_rounds": r.r.count.Rounds, "wall_seconds": time.Since(start).Seconds()}
	encoded, _ := json.Marshal(result)
	if e = os.WriteFile(os.Getenv("DSVERT_P5_OUTER_MODES_OUTPUT"), encoded, 0600); e != nil {
		t.Fatal(e)
	}
}
