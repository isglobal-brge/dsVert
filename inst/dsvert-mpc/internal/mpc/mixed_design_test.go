//go:build dsvert_p5_test

package mpc

// General Gaussian designs from admitted linear moments, tests only. Random
// intercept/slope covariance and crossed effects use the same REML solver.
// This does not implement nonlinear Laplace or PQL group releases.
import (
	"encoding/json"
	"fmt"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
	"math"
	"math/big"
	"os"
	"testing"
	"time"
)

type mixedDesign struct {
	X                                          [][]float64
	Y, Slope                                   []float64
	A, B                                       []int
	ColumnOwners                               []int
	Owners, YOwner, AOwner, BOwner, SlopeOwner int
	Structure                                  string
}
type mixedMoments struct {
	gram         [][]*big.Rat
	n, p, na, nb int
	structure    string
}

func mixedDimension(m mixedMoments) int {
	if m.structure == "slope" {
		return 3
	}
	return 2
}

func mixedModel(t *testing.T, m mixedMoments, parameters []pqlInterval) (objective mixedJet, beta, variance []pqlInterval, covariance [][]pqlInterval) {
	dim := len(parameters)
	q := len(m.gram) - m.p - 1
	pars := make([]mixedJet, dim)
	for i, v := range parameters {
		pars[i] = mixedConstant(v, dim)
		pars[i].d[i] = pqlPoint(big.NewRat(1, 1))
	}
	G := mixedZeros(q, q, dim)
	if m.structure == "slope" {
		for i := 0; i < m.na; i++ {
			G[2*i][2*i] = pars[0]
			G[2*i+1][2*i+1] = pars[1]
			G[2*i][2*i+1] = pars[2]
			G[2*i+1][2*i] = pars[2]
		}
	} else {
		for i := 0; i < q; i++ {
			k := 0
			if i >= m.na {
				k = 1
			}
			G[i][i] = pars[k]
		}
	}
	ginv, logg := mixedInverse(t, G)
	K := mixedZeros(q, q, dim)
	U := mixedZeros(q, m.p+1, dim)
	base := mixedZeros(m.p+1, m.p+1, dim)
	idx := func(j int) int {
		if j == m.p {
			return m.p + q
		}
		return j
	}
	for i := 0; i < q; i++ {
		for j := 0; j < q; j++ {
			K[i][j] = ginv[i][j].add(mixedConstant(pqlPoint(m.gram[m.p+i][m.p+j]), dim))
		}
		for j := 0; j <= m.p; j++ {
			U[i][j] = mixedConstant(pqlPoint(m.gram[m.p+i][idx(j)]), dim)
		}
	}
	for i := 0; i <= m.p; i++ {
		for j := 0; j <= m.p; j++ {
			base[i][j] = mixedConstant(pqlPoint(m.gram[idx(i)][idx(j)]), dim)
		}
	}
	ki, logk := mixedInverse(t, K)
	correction := mixedProduct(mixedTranspose(U), mixedProduct(ki, U))
	for i := range base {
		for j := range base[i] {
			base[i][j] = base[i][j].sub(correction[i][j])
		}
	}
	A := mixedZeros(m.p, m.p, dim)
	rhs := mixedZeros(m.p, 1, dim)
	for i := range A {
		for j := range A[i] {
			A[i][j] = base[i][j]
		}
		rhs[i][0] = base[i][m.p]
	}
	ai, loga := mixedInverse(t, A)
	b := mixedProduct(ai, rhs)
	sse := base[m.p][m.p]
	for i := range b {
		sse = sse.sub(b[i][0].mul(rhs[i][0]))
	}
	df := int64(m.n - m.p)
	sigma := sse.mul(mixedConstant(pqlPoint(big.NewRat(1, df)), dim))
	objective = logg.add(logk).add(loga).add(mixedNumber(df, dim).mul(sigma.log(t)))
	// Constant includes log |X' V^-1 X| in the same REML normalization as lmer.
	pi := pqlAround(new(big.Rat).SetFloat64(math.Pi), new(big.Rat).SetFloat64(math.Nextafter(math.Pi, math.Inf(1))-math.Pi))
	constant := mixedConstant(mixedMul(pi, pqlPoint(big.NewRat(2, 1))), dim).log(t).add(mixedNumber(1, dim))
	objective = objective.add(mixedNumber(df, dim).mul(constant))
	beta = make([]pqlInterval, m.p)
	covariance = make([][]pqlInterval, m.p)
	for i := range beta {
		beta[i] = b[i][0].v
		covariance[i] = make([]pqlInterval, m.p)
		for j := range beta {
			covariance[i][j] = ai[i][j].mul(sigma).v
		}
	}
	variance = []pqlInterval{pars[0].mul(sigma).v, pars[1].mul(sigma).v}
	if dim == 3 {
		variance = append(variance, pars[2].mul(sigma).v)
	}
	variance = append(variance, sigma.v)
	return
}

func mixedFloatInverse(a [][]float64) [][]float64 {
	n := len(a)
	v := make([][]float64, n)
	for i := range v {
		v[i] = make([]float64, 2*n)
		copy(v[i], a[i])
		v[i][n+i] = 1
	}
	for j := 0; j < n; j++ {
		pivot := j
		for k := j + 1; k < n; k++ {
			if math.Abs(v[k][j]) > math.Abs(v[pivot][j]) {
				pivot = k
			}
		}
		if math.Abs(v[pivot][j]) < 1e-100 {
			return nil
		}
		v[j], v[pivot] = v[pivot], v[j]
		s := v[j][j]
		for k := range v[j] {
			v[j][k] /= s
		}
		for i := range v {
			if i != j {
				s = v[i][j]
				for k := range v[i] {
					v[i][k] -= s * v[j][k]
				}
			}
		}
	}
	out := make([][]float64, n)
	for i := range out {
		out[i] = append([]float64(nil), v[i][n:]...)
	}
	return out
}
func mixedValid(v []*big.Rat) bool {
	if v[0].Sign() <= 0 || v[1].Sign() <= 0 {
		return false
	}
	return len(v) == 2 || new(big.Rat).Sub(new(big.Rat).Mul(v[0], v[1]), new(big.Rat).Mul(v[2], v[2])).Sign() > 0
}

func mixedFit(t *testing.T, m mixedMoments) map[string]any {
	dim := mixedDimension(m)
	at := make([]*big.Rat, dim)
	for i := range at {
		at[i] = new(big.Rat)
		if i < 2 {
			at[i].SetInt64(1)
		}
	}
	points := func(v []*big.Rat) []pqlInterval {
		out := make([]pqlInterval, len(v))
		for i := range v {
			out[i] = pqlPoint(v[i])
		}
		return out
	}
	var center mixedJet
	passes := 0
	for ; passes < 80; passes++ {
		center, _, _, _ = mixedModel(t, m, points(at))
		h := make([][]float64, dim)
		grad := make([]float64, dim)
		for i := range h {
			grad[i] = toFloat(center.d[i].center())
			h[i] = make([]float64, dim)
			for j := range h[i] {
				h[i][j] = toFloat(center.h[i][j].center())
			}
		}
		inv := mixedFloatInverse(h)
		delta := make([]*big.Rat, dim)
		descent := 0.0
		for i := range delta {
			delta[i] = new(big.Rat)
			if inv != nil {
				for j := range delta {
					delta[i].Add(delta[i], new(big.Rat).Mul(new(big.Rat).SetFloat64(inv[i][j]), center.d[j].center()))
				}
			}
			descent += grad[i] * toFloat(delta[i])
		}
		if descent <= 0 {
			for i := range delta {
				delta[i].Set(center.d[i].center())
			}
		}
		size := 0.0
		for _, v := range delta {
			size = math.Max(size, math.Abs(toFloat(v)))
		}
		t.Logf("general Gaussian REML pass=%d objective=%.12g step=%.3g", passes, toFloat(center.v.center()), size)
		if size < 1e-35 {
			break
		}
		accepted := false
		for damping := 0; damping < 70; damping++ {
			next := make([]*big.Rat, dim)
			for i := range next {
				next[i] = new(big.Rat).Sub(at[i], delta[i])
				next[i].SetFrac(roundRat(next[i], laplaceFraction), pow2(laplaceFraction))
			}
			if mixedValid(next) {
				candidate, _, _, _ := mixedModel(t, m, points(next))
				// Optimization uses interval centers: the shared uncertain
				// log(2*pi) constant otherwise hides small improvements. These
				// search decisions are not evidence of convergence; the final
				// whole-ball contraction check is mandatory.
				if candidate.v.center().Cmp(center.v.center()) < 0 || size < 1e-20 {
					at = next
					accepted = true
					break
				}
			}
			for i := range delta {
				delta[i].Quo(delta[i], big.NewRat(2, 1))
			}
			size /= 2
		}
		if !accepted {
			t.Fatal("Gaussian REML line search unresolved")
		}
	}
	if passes == 80 {
		t.Fatal("Gaussian REML optimizer exhausted")
	}
	// A fresh interval evaluation over the entire ball encloses the Jacobian.
	// The inverse is only a numerical preconditioner; exact residuals certify it.
	radius := fixed.ULP(90)
	box := make([]pqlInterval, dim)
	for i := range box {
		box[i] = pqlAround(at[i], radius)
	}
	ball, beta, variance, covariance := mixedModel(t, m, box)
	center, _, _, _ = mixedModel(t, m, points(at))
	H := make(fixed.Matrix, dim)
	hf := make([][]float64, dim)
	score := make([]*big.Rat, dim)
	for i := range H {
		H[i] = make([]*big.Rat, dim)
		hf[i] = make([]float64, dim)
		score[i] = center.d[i].center()
		for j := range H {
			H[i][j] = center.h[i][j].center()
			hf[i][j] = toFloat(H[i][j])
		}
	}
	// LDL also verifies strict local curvature throughout the ball.
	hj := mixedZeros(dim, dim, 0)
	for i := range hj {
		for j := range hj {
			hj[i][j] = mixedConstant(ball.h[i][j], 0)
		}
	}
	mixedInverse(t, hj)
	invf := mixedFloatInverse(hf)
	if invf == nil {
		t.Fatal("Gaussian REML Hessian singular")
	}
	inv := make(fixed.Matrix, dim)
	matrixError, scoreError := new(big.Rat), new(big.Rat)
	for i := range inv {
		inv[i] = make([]*big.Rat, dim)
		row := new(big.Rat)
		for j := range inv {
			inv[i][j] = new(big.Rat).SetFloat64(invf[i][j])
			row.Add(row, ball.h[i][j].errorAt(H[i][j]))
		}
		if row.Cmp(matrixError) > 0 {
			matrixError.Set(row)
		}
		if e := center.d[i].errorAt(score[i]); e.Cmp(scoreError) > 0 {
			scoreError.Set(e)
		}
	}
	root, e := fixed.NonlinearCertificate(H, inv, score, matrixError, scoreError, new(big.Rat), radius)
	if e != nil {
		t.Fatal("Gaussian REML root certificate", e)
	}
	ce, seError := new(big.Rat), new(big.Rat)
	values := func(v []pqlInterval) []float64 {
		out := make([]float64, len(v))
		for i, z := range v {
			out[i] = toFloat(z.center())
			err := z.errorAt(new(big.Rat).SetFloat64(out[i]))
			if err.Cmp(ce) > 0 {
				ce.Set(err)
			}
		}
		return out
	}
	coefficients, variances := values(beta), values(variance)
	ses := make([]float64, len(beta))
	for i := range ses {
		v := covariance[i][i]
		if v.lo.Sign() <= 0 {
			t.Fatal("Gaussian variance interval reaches zero")
		}
		ses[i] = math.Sqrt(toFloat(v.center()))
		z := new(big.Rat).SetFloat64(ses[i])
		err := new(big.Rat).Quo(v.errorAt(new(big.Rat).Mul(z, z)), z)
		if err.Cmp(seError) > 0 {
			seError.Set(err)
		}
	}
	ll := mixedMul(ball.v, pqlPoint(big.NewRat(-1, 2)))
	loglik := toFloat(ll.center())
	le := ll.errorAt(new(big.Rat).SetFloat64(loglik))
	components := map[string]fixed.ErrorComponent{}
	for _, name := range []string{"input-quantization", "local-factor-evaluation", "chain-reduction", "mpc-arithmetic", "approximation", "release-conversion"} {
		components[name] = fixed.ErrorComponent{Coefficient: new(big.Rat), StandardError: new(big.Rat), Objective: new(big.Rat)}
	}
	// Exact input encoding and chain totals introduce no numerical error. The
	// complete public interval graph, including conversions, is charged once.
	components["solver-conditioning"] = fixed.ErrorComponent{Coefficient: ce, StandardError: seError, Objective: le}
	cert, e := fixed.Assemble(components, new(big.Rat).Abs(ll.center()))
	if e != nil || !cert.Complete || !cert.Pass {
		t.Fatal("Gaussian REML complete certificate", e, cert)
	}
	return map[string]any{"coefficients": coefficients, "variance_components": variances, "se": ses, "loglik": loglik, "certificate": cert, "root_certificate": root, "passes": passes + 1, "whole_fit_certificate": true, "production_release": false, "guard_integrated": false, "test_dealer_entry": false, "preprocessing": "chain-only", "scope": "general Gaussian REML; admitted linear group and cell moments; certified interior stationary solution; nonlinear GLMM and variance boundary search excluded"}
}

func mixedDesignMoments(t *testing.T, d mixedDesign) (mixedMoments, map[string]any) {
	n := len(d.Y)
	if n == 0 || len(d.X) != n || len(d.A) != n || d.Owners < 2 || d.Owners > 3 || (d.Structure != "slope" && d.Structure != "crossed") {
		t.Fatal("general Gaussian design shape")
	}
	p := len(d.X[0])
	if p == 0 || len(d.ColumnOwners) != p || d.Structure == "slope" && len(d.Slope) != n || d.Structure == "crossed" && len(d.B) != n {
		t.Fatal("general Gaussian columns")
	}
	for _, o := range append(append([]int(nil), d.ColumnOwners...), d.YOwner, d.AOwner, d.BOwner, d.SlopeOwner) {
		if o < 0 || o >= d.Owners {
			t.Fatal("Gaussian column owner")
		}
	}
	na, nb := 0, 0
	groupsA, groupsB, cells := map[int]int{}, map[int]int{}, map[[2]int]int{}
	for i := range d.Y {
		if len(d.X[i]) != p || d.A[i] < 0 {
			t.Fatal("Gaussian row")
		}
		na = max(na, d.A[i]+1)
		groupsA[d.A[i]]++
		if d.Structure == "crossed" {
			if d.B[i] < 0 {
				t.Fatal("Gaussian crossing")
			}
			nb = max(nb, d.B[i]+1)
			groupsB[d.B[i]]++
			cells[[2]int{d.A[i], d.B[i]}]++
		}
	}
	if len(groupsA) != na || d.Structure == "crossed" && len(groupsB) != nb {
		t.Fatal("Gaussian empty marginal level")
	}
	// Same conservative subset rule as the earlier admitted Gaussian fixture.
	// Missing cells are allowed; every released nonempty cell must pass.
	minimum := max(5, 3*p)
	for _, counts := range []map[int]int{groupsA, groupsB} {
		for _, c := range counts {
			if c < minimum {
				t.Fatal("Gaussian group below subset admission")
			}
		}
	}
	for _, c := range cells {
		if c < minimum {
			t.Fatal("Gaussian nonempty cell below subset admission")
		}
	}
	// This is synthetic input validation, not a production admission protocol.
	// Apply the existing two-valued-column rule within every released subset.
	subsets := map[string][]int{}
	for i := range d.Y {
		keys := []string{fmt.Sprintf("a/%d", d.A[i])}
		if d.Structure == "crossed" {
			keys = append(keys, fmt.Sprintf("b/%d", d.B[i]), fmt.Sprintf("cell/%d/%d", d.A[i], d.B[i]))
		}
		for _, key := range keys {
			subsets[key] = append(subsets[key], i)
		}
	}
	for _, rows := range subsets {
		for j := 0; j < p; j++ {
			counts := map[float64]int{}
			for _, i := range rows {
				counts[d.X[i][j]]++
			}
			if len(counts) == 2 {
				for _, count := range counts {
					if count < 5 {
						t.Fatal("Gaussian subset column below nfilter.tab")
					}
				}
			}
		}
	}
	integer, fraction, maxColumn := mixedDesignFactors(t, d, p, na, nb)
	width := len(integer[0])
	bound := new(big.Int).Mul(big.NewInt(int64(n)), new(big.Int).Mul(maxColumn, maxColumn))
	bound = pow2(uint(bound.BitLen() + 1))
	chain := cross.NewSyntheticTotals(t, d.Owners, n, bound)
	m := mixedMoments{n: n, p: p, na: na, nb: nb, structure: d.Structure, gram: make([][]*big.Rat, width)}
	for i := range m.gram {
		m.gram[i] = make([]*big.Rat, width)
	}
	for j := 0; j < width; j++ {
		for k := j; k < width; k++ {
			terms := make([][][]*big.Int, n)
			for i := range terms {
				terms[i] = make([][]*big.Int, d.Owners)
				for o := range terms[i] {
					terms[i][o] = []*big.Int{new(big.Int).Mul(integer[i][j][o], integer[i][k][o])}
				}
			}
			v := new(big.Rat).SetFrac(chain.Total(t, terms, bound), pow2(2*fraction))
			m.gram[j][k] = v
			m.gram[k][j] = new(big.Rat).Set(v)
		}
	}
	return m, chain.Measurement()
}

// Shared owner-local design compiler. Nonlinear callers use its row factors
// for protected entry; only mixedDesignMoments releases Gaussian totals.
func mixedDesignFactors(t *testing.T, d mixedDesign, p, na, nb int) ([][][]*big.Int, uint, *big.Int) {
	n := len(d.Y)
	q := na + nb
	if d.Structure == "slope" {
		q = 2 * na
	}
	width := p + q + 1
	// A column is a product of owner-local factors. Group indicators remain at
	// their owner even when a random slope is held by a different owner.
	factors := make([][][]*big.Rat, n)
	fraction := uint(0)
	for i := range factors {
		factors[i] = make([][]*big.Rat, width)
		for j := range factors[i] {
			factors[i][j] = make([]*big.Rat, d.Owners)
			for o := range factors[i][j] {
				factors[i][j][o] = big.NewRat(1, 1)
			}
		}
		set := func(j, o int, x float64) {
			if math.IsNaN(x) || math.IsInf(x, 0) {
				t.Fatal("nonfinite Gaussian input")
			}
			v := new(big.Rat).SetFloat64(x)
			factors[i][j][o].Mul(factors[i][j][o], v)
			fraction = max(fraction, uint(v.Denom().BitLen()-1))
		}
		for j, x := range d.X[i] {
			set(j, d.ColumnOwners[j], x)
		}
		set(width-1, d.YOwner, d.Y[i])
		if d.Structure == "slope" {
			for a := 0; a < na; a++ {
				v := 0.0
				if a == d.A[i] {
					v = 1
				}
				set(p+2*a, d.AOwner, v)
				set(p+2*a+1, d.AOwner, v)
				set(p+2*a+1, d.SlopeOwner, d.Slope[i])
			}
		} else {
			for a := 0; a < na; a++ {
				v := 0.0
				if a == d.A[i] {
					v = 1
				}
				set(p+a, d.AOwner, v)
			}
			for b := 0; b < nb; b++ {
				v := 0.0
				if b == d.B[i] {
					v = 1
				}
				set(p+na+b, d.BOwner, v)
			}
		}
	}
	// One scale per column, placed at the owner of its numeric value.
	integer := make([][][]*big.Int, n)
	maxColumn := new(big.Int)
	for i := range integer {
		integer[i] = make([][]*big.Int, width)
		for j := range integer[i] {
			integer[i][j] = make([]*big.Int, d.Owners)
			valueOwner := d.AOwner
			if j < p {
				valueOwner = d.ColumnOwners[j]
			} else if j == width-1 {
				valueOwner = d.YOwner
			} else if d.Structure == "slope" && (j-p)%2 == 1 {
				valueOwner = d.SlopeOwner
			} else if d.Structure == "crossed" && j >= p+na {
				valueOwner = d.BOwner
			}
			product := big.NewInt(1)
			for o, v := range factors[i][j] {
				if o == valueOwner {
					v = new(big.Rat).Mul(v, new(big.Rat).SetInt(pow2(fraction)))
				}
				if !v.IsInt() {
					t.Fatal("Gaussian factor encoding must be exact")
				}
				integer[i][j][o] = new(big.Int).Set(v.Num())
				product.Mul(product, v.Num())
			}
			product.Abs(product)
			if product.Cmp(maxColumn) > 0 {
				maxColumn.Set(product)
			}
		}
	}
	return integer, fraction, maxColumn
}

func TestMixedDesignFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_MIXED_INPUT")
	if path == "" {
		t.Skip("explicit general Gaussian design fixture")
	}
	start := time.Now()
	data, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var d mixedDesign
	if e = decodeDesignFixture(data, &d); e != nil {
		t.Fatal(e)
	}
	m, measure := mixedDesignMoments(t, d)
	result := mixedFit(t, m)
	result["family"] = "gaussian-general-" + d.Structure
	result["n"] = m.n
	result["owners"] = d.Owners
	result["chain"] = measure
	result["admission"] = "synthetic subset validation only; production admission pending"
	result["wall_seconds"] = time.Since(start).Seconds()
	encoded, e := json.Marshal(result)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(os.Getenv("DSVERT_P5_MIXED_OUTPUT"), encoded, 0600); e != nil {
		t.Fatal(e)
	}
	t.Log(fmt.Sprintf("general Gaussian %s n=%d owners=%d", d.Structure, m.n, d.Owners))
}
