//go:build dsvert_p5_test

package mpc

import (
	"encoding/json"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
	"math"
	"math/big"
	"os"
	"testing"
	"time"
)

func (m outerMixed) laplaceGraph(t *testing.T, theta []*big.Rat, modeErrors []*big.Rat, radius *big.Rat, objective bool) (*numericGraph, []int) {
	dim := len(theta)
	g := &numericGraph{fraction: m.fraction}
	a := generalGraph{g, t}
	jet := outerAlgebra{a}
	rows, ys, y2 := m.inputs(g)
	pars, point := make([]pqlInterval, dim), make([]pqlInterval, dim)
	for j, v := range theta {
		pars[j] = pqlAround(v, radius)
		point[j] = pqlPoint(v)
	}
	P, logG := m.precision(t, pars[m.p:], dim)
	P0, logG0 := m.precision(t, point[m.p:], dim)
	for j := range P {
		for k := range P {
			P[j][k] = outerPublicAround(P[j][k], P0[j][k], g.fraction)
		}
	}
	logG = outerPublicAround(logG, logG0, g.fraction)
	modes := make([]int, m.q)
	L := big.NewRat(int64(65536*m.n*dim*m.q), 1)
	for j := range modes {
		e := new(big.Rat).Add(modeErrors[j], new(big.Rat).Mul(L, radius))
		modes[j] = pqlGraphInput(g, len(m.entries)+j, big.NewRat(-1, 1), big.NewRat(1, 1), e)
	}
	H := jet.zeros(m.q, m.q)
	ll := a.number(0)
	for j := range H {
		for k := range H {
			H[j][k] = jet.constant(outerParameter(g, P[j][k].v))
			if objective {
				ll = a.sub(ll, a.scale(a.mul(a.mul(modes[j], H[j][k].v), modes[k]), big.NewRat(1, 2)))
			}
		}
	}
	w, w1, w2, residual := make([]int, m.blocks), make([]int, m.blocks), make([]int, m.blocks), make([]int, m.blocks)
	for b, row := range rows {
		eta := a.number(0)
		for j := 0; j < m.p; j++ {
			eta = a.add(eta, a.mul(row[j], outerParameter(g, pars[j])))
		}
		for j := range modes {
			eta = a.add(eta, a.mul(row[m.p+j], modes[j]))
		}
		eta = a.rangeOf(eta, big.NewRat(-5, 2), big.NewRat(5, 2))
		ex := outerExp(t, g, eta)
		mu := ex
		normalizer := ex
		if m.d.Family == "binomial" {
			mu = a.mul(ex, outerReciprocal(g, a.add(a.number(1), ex)))
			mu = a.rangeOf(mu, big.NewRat(1, 16), big.NewRat(15, 16))
			w[b] = a.rangeOf(a.mul(mu, a.sub(a.number(1), mu)), big.NewRat(1, 32), big.NewRat(1, 4))
			w1[b] = a.mul(w[b], a.sub(a.number(1), a.scale(mu, big.NewRat(2, 1))))
			w2[b] = a.mul(w[b], a.sub(a.number(1), a.scale(w[b], big.NewRat(6, 1))))
			if objective {
				normalizer = outerLog(t, g, a.add(a.number(1), ex))
			}
		} else {
			w[b] = a.rangeOf(ex, big.NewRat(1, 16), big.NewRat(16, 1))
			w1[b] = w[b]
			w2[b] = w[b]
		}
		residual[b] = a.sub(ys[b], a.scale(mu, big.NewRat(int64(m.d.Repeat), 1)))
		for j := range H {
			for k := 0; k <= j; k++ {
				if m.randomPair(j, k) {
					H[j][k].v = a.add(H[j][k].v, a.scale(a.mul(w[b], a.mul(row[m.p+j], row[m.p+k])), big.NewRat(int64(m.d.Repeat), 1)))
					H[k][j] = H[j][k]
				}
			}
		}
		if objective {
			ll = a.add(ll, a.sub(a.mul(ys[b], eta), a.scale(normalizer, big.NewRat(int64(m.d.Repeat), 1))))
		}
		if objective && m.d.Family == "poisson" {
			log2 := mixedLogPoint(t, big.NewRat(2, 1))
			ll = a.sub(ll, a.mul(outerParameter(g, mixedMul(log2, pqlPoint(big.NewRat(1, 2)))), a.sub(y2[b], ys[b])))
		}
	}
	inverse, logH := m.conditionalInverse(jet, H, objective, m.covarianceUpper(pars[m.p:]))
	hi := a.zeros(m.q, m.q)
	for j := range hi {
		for k := range hi {
			hi[j][k] = inverse[j][k].v
		}
	}
	if objective {
		ll = a.sub(ll, a.scale(a.add(logH.v, outerParameter(g, logG.v)), big.NewRat(1, 2)))
	}
	first := a.zeros(dim, m.q)
	for j := 0; j < dim; j++ {
		rhs := make([]int, m.q)
		for u := range rhs {
			rhs[u] = a.number(0)
			for v := range rhs {
				rhs[u] = a.add(rhs[u], a.mul(outerParameter(g, P[u][v].d[j]), modes[v]))
			}
		}
		if j < m.p {
			for b, row := range rows {
				for u := range rhs {
					rhs[u] = a.add(rhs[u], a.scale(a.mul(a.mul(row[m.p+u], w[b]), row[j]), big.NewRat(int64(m.d.Repeat), 1)))
				}
			}
		}
		for u := range rhs {
			first[j][u] = g.neg(a.dot(hi[u], rhs))
		}
	}
	// ||b_j||2 <= max(2048*sqrt(q), 8*sqrt(2)*n); the larger
	// rational D also bounds individual coordinates for every parameter box.
	D := big.NewRat(int64(2048*m.q+16*m.n+1), 1)
	etaD := new(big.Rat).Add(big.NewRat(1, 1), new(big.Rat).Mul(big.NewRat(2, 1), D))
	for j := range first {
		for k := range first[j] {
			first[j][k] = a.rangeOf(first[j][k], new(big.Rat).Neg(D), D)
		}
	}
	etaFirst := a.zeros(m.blocks, dim)
	leverage := make([]int, m.blocks)
	for b, row := range rows {
		for j := 0; j < dim; j++ {
			if j < m.p {
				etaFirst[b][j] = row[j]
			}
			etaFirst[b][j] = a.add(etaFirst[b][j], a.dot(row[m.p:], first[j]))
			etaFirst[b][j] = a.rangeOf(etaFirst[b][j], new(big.Rat).Neg(etaD), etaD)
		}
		projected := make([]int, m.q)
		for u := range projected {
			projected[u] = a.dot(hi[u], row[m.p:])
		}
		leverage[b] = a.dot(row[m.p:], projected)
		leverage[b] = a.rangeOf(leverage[b], new(big.Rat), big.NewRat(1, 1))
	}
	Hj := make([][][]int, dim)
	A := make([][][]int, dim)
	gradient := make([]int, dim)
	for j := 0; j < dim; j++ {
		Hj[j], A[j] = a.zeros(m.q, m.q), a.zeros(m.q, m.q)
		gradient[j] = a.scale(outerParameter(g, logG.d[j]), big.NewRat(-1, 2))
		for u := range modes {
			for v := range modes {
				Hj[j][u][v] = outerParameter(g, P[u][v].d[j])
				gradient[j] = a.sub(gradient[j], a.scale(a.mul(a.mul(modes[u], Hj[j][u][v]), modes[v]), big.NewRat(1, 2)))
			}
		}
		for b, row := range rows {
			if j < m.p {
				gradient[j] = a.add(gradient[j], a.mul(residual[b], row[j]))
			}
			for u := range modes {
				for v := 0; v <= u; v++ {
					if m.randomPair(u, v) {
						Hj[j][u][v] = a.add(Hj[j][u][v], a.scale(a.mul(a.mul(w1[b], etaFirst[b][j]), a.mul(row[m.p+u], row[m.p+v])), big.NewRat(int64(m.d.Repeat), 1)))
						Hj[j][v][u] = Hj[j][u][v]
					}
				}
			}
		}
		tr := a.number(0)
		for u := range modes {
			for v := range modes {
				column := make([]int, m.q)
				for k := range column {
					column[k] = Hj[j][k][v]
				}
				A[j][u][v] = a.dot(hi[u], column)
				if u == v {
					tr = a.add(tr, A[j][u][v])
				}
			}
		}
		gradient[j] = a.sub(gradient[j], a.scale(tr, big.NewRat(1, 2)))
	}
	information := a.zeros(dim, dim)
	D2 := new(big.Rat).Add(new(big.Rat).Mul(big.NewRat(int64(32*m.n), 1), new(big.Rat).Mul(etaD, etaD)), new(big.Rat).Add(new(big.Rat).Mul(big.NewRat(8192, 1), D), big.NewRat(int64(524288*m.q), 1)))
	for j := 0; j < dim; j++ {
		for k := 0; k <= j; k++ {
			rhs := make([]int, m.q)
			for u := range rhs {
				rhs[u] = a.number(0)
				for v := range rhs {
					rhs[u] = a.add(rhs[u], a.add(a.mul(outerParameter(g, P[u][v].d[j]), first[k][v]), a.mul(outerParameter(g, P[u][v].d[k]), first[j][v])))
					rhs[u] = a.add(rhs[u], a.mul(outerParameter(g, P[u][v].h[j][k]), modes[v]))
				}
			}
			weighted := make([]int, m.blocks)
			for b := range rows {
				weighted[b] = a.mul(w1[b], a.mul(etaFirst[b][j], etaFirst[b][k]))
			}
			for u := range rhs {
				column := make([]int, m.blocks)
				for b, row := range rows {
					column[b] = row[m.p+u]
				}
				rhs[u] = a.add(rhs[u], a.scale(a.dot(column, weighted), big.NewRat(int64(m.d.Repeat), 1)))
			}
			second := make([]int, m.q)
			for u := range second {
				second[u] = g.neg(a.dot(hi[u], rhs))
				second[u] = a.rangeOf(second[u], new(big.Rat).Neg(D2), D2)
			}
			info := a.scale(outerParameter(g, logG.h[j][k]), big.NewRat(1, 2))
			trace := a.number(0)
			for u := range modes {
				for v := range modes {
					info = a.add(info, a.mul(a.mul(first[k][u], outerParameter(g, P[u][v].d[j])), modes[v]))
					info = a.add(info, a.scale(a.mul(a.mul(modes[u], outerParameter(g, P[u][v].h[j][k])), modes[v]), big.NewRat(1, 2)))
					trace = a.add(trace, a.sub(a.mul(hi[u][v], outerParameter(g, P[v][u].h[j][k])), a.mul(A[j][u][v], A[k][v][u])))
				}
			}
			for b, row := range rows {
				if j < m.p {
					info = a.add(info, a.scale(a.mul(a.mul(w[b], row[j]), etaFirst[b][k]), big.NewRat(int64(m.d.Repeat), 1)))
				}
				etaSecond := a.dot(row[m.p:], second)
				term := a.add(a.mul(a.mul(w2[b], etaFirst[b][j]), etaFirst[b][k]), a.mul(w1[b], etaSecond))
				trace = a.add(trace, a.scale(a.mul(term, leverage[b]), big.NewRat(int64(m.d.Repeat), 1)))
			}
			information[j][k] = a.add(info, a.scale(trace, big.NewRat(1, 2)))
			information[k][j] = information[j][k]
		}
	}
	out := append([]int{ll}, gradient...)
	for _, row := range information {
		out = append(out, row...)
	}
	return fittedPrune(g, out)
}

func outerPositive(A fixed.Matrix) bool {
	n := len(A)
	L := make(fixed.Matrix, n)
	d := make([]*big.Rat, n)
	for i := range L {
		L[i] = make([]*big.Rat, n)
		for j := range L[i] {
			L[i][j] = new(big.Rat)
		}
	}
	for i := range L {
		for j := 0; j < i; j++ {
			v := new(big.Rat).Set(A[i][j])
			for k := 0; k < j; k++ {
				v.Sub(v, new(big.Rat).Mul(new(big.Rat).Mul(L[i][k], d[k]), L[j][k]))
			}
			L[i][j].Quo(v, d[j])
		}
		d[i] = new(big.Rat).Set(A[i][i])
		for k := 0; k < i; k++ {
			d[i].Sub(d[i], new(big.Rat).Mul(new(big.Rat).Mul(L[i][k], L[i][k]), d[k]))
		}
		if d[i].Sign() <= 0 {
			return false
		}
	}
	return true
}
func (m outerMixed) parameterPoint(theta []*big.Rat) bool {
	norm := new(big.Rat)
	for _, v := range theta[:m.p] {
		norm.Add(norm, new(big.Rat).Abs(v))
	}
	if norm.Cmp(big.NewRat(1, 2)) >= 0 {
		return false
	}
	v := theta[m.p:]
	if m.d.Structure == "slope" {
		for _, sign := range []int64{-1, 1} {
			a, b, c := new(big.Rat).Mul(big.NewRat(sign, 1), v[0]), new(big.Rat).Mul(big.NewRat(sign, 1), v[1]), new(big.Rat).Mul(big.NewRat(sign, 1), v[2])
			offset := big.NewRat(-1, 64)
			if sign < 0 {
				offset = big.NewRat(1, 2)
			}
			a.Add(a, offset)
			b.Add(b, offset)
			if a.Sign() <= 0 || b.Sign() <= 0 || new(big.Rat).Sub(new(big.Rat).Mul(a, b), new(big.Rat).Mul(c, c)).Sign() <= 0 {
				return false
			}
		}
	} else {
		for _, x := range v {
			if x.Cmp(big.NewRat(1, 64)) <= 0 || x.Cmp(big.NewRat(1, 2)) >= 0 {
				return false
			}
		}
	}
	return true
}
func outerStep(t *testing.T, A fixed.Matrix, score []*big.Rat) []*big.Rat {
	matrix := make(fixed.Matrix, len(A))
	for j := range A {
		matrix[j] = make([]*big.Rat, len(A))
		for k := range A {
			matrix[j][k] = new(big.Rat).Set(A[j][k])
		}
	}
	if !outerPositive(matrix) {
		shift := big.NewRat(1, 1)
		for j, row := range matrix {
			v := new(big.Rat).Neg(row[j])
			for k, x := range row {
				if j != k {
					v.Add(v, new(big.Rat).Abs(x))
				}
			}
			v.Add(v, big.NewRat(1, 1))
			if v.Cmp(shift) > 0 {
				shift.Set(v)
			}
		}
		for j := range matrix {
			matrix[j][j].Add(matrix[j][j], shift)
		}
	}
	inverse := fittedInverse(t, matrix)
	step := make([]*big.Rat, len(score))
	for j := range step {
		step[j] = new(big.Rat)
		for k, v := range inverse[j] {
			step[j].Add(step[j], new(big.Rat).Mul(v, score[k]))
		}
	}
	return step
}

// Numerical optimization can stop below its evaluation uncertainty. This is
// only a candidate rule; the subsequent whole-ball certificate is mandatory.
func outerScoreNoise(t *testing.T, info fixed.Matrix, values []pqlInterval, fraction uint) *big.Rat {
	maximum := new(big.Rat)
	for _, value := range values {
		e := outerErrorAt(value, outerCenter(value, fraction))
		if e.Cmp(maximum) > 0 {
			maximum.Set(e)
		}
	}
	return new(big.Rat).Mul(geeMatrixNorm(fittedInverse(t, info)), maximum)
}
func (m outerMixed) laplaceFit(t *testing.T) map[string]any {
	start := time.Now()
	r := newOuterSession(t, m.d.Owners, m.fraction, m.entries, m.inputFractions())
	defer r.r.Close()
	dim := m.p + 2
	if m.d.Structure == "slope" {
		dim++
	}
	theta := make([]*big.Rat, dim)
	for j := range theta {
		theta[j] = new(big.Rat)
		if j == m.p || j == m.p+1 {
			theta[j].Set(m.covarianceStart())
		}
	}
	trace := []map[string]any{}
	var values []pqlInterval
	var graph *numericGraph
	var out []int
	var modes [][]value
	var errs []*big.Rat
	var info fixed.Matrix
	done := false
	final := false
	lastStep := math.Inf(1)
	for pass := 0; pass < 18; pass++ {
		public := make([]pqlInterval, dim)
		for j, v := range theta {
			public[j] = pqlPoint(v)
		}
		var inner int
		modeTarget := uint(80)
		if lastStep < 1e-3 {
			modeTarget = 200
		}
		if final {
			modeTarget = 400
		}
		modes, errs, inner = m.solveModesAt(t, r, public[:m.p], public[m.p:], modeTarget, modes)
		objective := final && lastStep < 1e-30
		graph, out = m.laplaceGraph(t, theta, errs, new(big.Rat), objective)
		inputs := r.inputs(len(m.entries))
		for o := range inputs {
			inputs[o] = append(inputs[o], modes[o]...)
		}
		var ok bool
		_, values, ok = r.evaluate(graph, inputs, nil, out, nil)
		if !ok {
			t.Fatal("outer Laplace numerical evaluation")
		}
		info = make(fixed.Matrix, dim)
		score := make([]*big.Rat, dim)
		for j := range info {
			score[j] = values[1+j].center()
			info[j] = make([]*big.Rat, dim)
			for k := range info {
				info[j][k] = values[1+dim+j*dim+k].center()
			}
		}
		step := outerStep(t, info, score)
		size := 0.0
		for _, v := range step {
			size = math.Max(size, math.Abs(toFloat(v)))
		}
		t.Logf("general Laplace %s %s pass=%d mode_passes=%d step=%g elapsed=%g", m.d.Family, m.d.Structure, pass, inner, size, time.Since(start).Seconds())
		trace = append(trace, map[string]any{"pass": pass, "conditional_mode_certificate": true, "mode_passes": inner, "mode_l2_error_bound": errs[0], "objective_evaluated": objective, "step": size})
		covered := final && size < 1e-16 && outerPositive(info) && size <= toFloat(outerScoreNoise(t, info, values[1:1+dim], m.fraction))
		if objective && (size < 1e-52 || covered) {
			done = true
			break
		}
		if size < 1e-7 {
			final = true
		}
		lastStep = size
		for tries := 0; ; tries++ {
			candidate := make([]*big.Rat, dim)
			for j := range theta {
				candidate[j] = new(big.Rat).Add(theta[j], step[j])
			}
			if size < .15 && m.parameterPoint(candidate) {
				theta = candidate
				break
			}
			if tries == 100 {
				t.Fatal("Laplace covariance step leaves domain")
			}
			for j := range step {
				step[j].Quo(step[j], big.NewRat(2, 1))
			}
			size /= 2
		}
		for j := range theta {
			theta[j].SetFrac(roundRat(theta[j], 192), pow2(192))
		}
	}
	if !done {
		t.Fatal("general Laplace outer convergence")
	}
	if !outerPositive(info) {
		t.Fatal("Laplace candidate is not an interior local maximum")
	}
	inv := fittedInverse(t, info)
	fe := new(big.Rat)
	score := make([]*big.Rat, dim)
	for j := range score {
		score[j] = values[1+j].center()
		e := values[1+j].errorAt(score[j])
		if e.Cmp(fe) > 0 {
			fe.Set(e)
		}
	}
	radius := new(big.Rat)
	for _, row := range inv {
		v := new(big.Rat)
		for j, c := range row {
			v.Add(v, new(big.Rat).Mul(c, score[j]))
		}
		v.Abs(v)
		if v.Cmp(radius) > 0 {
			radius.Set(v)
		}
	}
	radius.Add(radius, new(big.Rat).Mul(geeMatrixNorm(inv), fe))
	radius.Mul(radius, big.NewRat(4, 1))
	if radius.Cmp(fixed.ULP(200)) < 0 {
		radius.Set(fixed.ULP(200))
	}
	radius = laplaceGraphError(graph, radius)
	if new(big.Rat).Mul(big.NewRat(int64(65536*m.n*dim*m.q), 1), radius).Cmp(big.NewRat(1, 16)) >= 0 {
		t.Fatal("Laplace mode ball")
	}
	betaBall := new(big.Rat).Mul(big.NewRat(int64(m.p), 1), radius)
	for _, v := range theta[:m.p] {
		betaBall.Add(betaBall, new(big.Rat).Abs(v))
	}
	if betaBall.Cmp(big.NewRat(1, 2)) >= 0 {
		t.Fatal("Laplace coefficient ball")
	}
	box, boxOut := m.laplaceGraph(t, theta, errs, radius, true)
	matrixError := new(big.Rat)
	for j := 0; j < dim; j++ {
		row := new(big.Rat)
		for k := 0; k < dim; k++ {
			ix := 1 + dim + j*dim + k
			row.Add(row, new(big.Rat).Add(graph.bound(out[ix]).Error(), new(big.Rat).Mul(big.NewRat(2, 1), box.bound(boxOut[ix]).Error())))
		}
		if row.Cmp(matrixError) > 0 {
			matrixError.Set(row)
		}
	}
	root, e := fixed.NonlinearCertificate(info, inv, score, matrixError, fe, new(big.Rat), radius)
	if e != nil {
		t.Fatal("general Laplace whole-ball certificate", e, "radius", toFloat(radius), "Hessian error", toFloat(matrixError))
	}
	coeff, se := make([]float64, dim), make([]float64, dim)
	ce, see := new(big.Rat).Set(root.Coefficient), new(big.Rat).Set(root.StandardError)
	for j := range theta {
		coeff[j] = toFloat(theta[j])
		ce.Add(ce, new(big.Rat).Abs(new(big.Rat).Sub(theta[j], new(big.Rat).SetFloat64(coeff[j]))))
		se[j] = math.Sqrt(toFloat(inv[j][j]))
		z := new(big.Rat).SetFloat64(se[j])
		see.Add(see, new(big.Rat).Quo(new(big.Rat).Abs(new(big.Rat).Sub(new(big.Rat).Mul(z, z), inv[j][j])), z))
	}
	ll := toFloat(values[0].center())
	oe := new(big.Rat).Add(graph.bound(out[0]).Error(), new(big.Rat).Mul(big.NewRat(2, 1), box.bound(boxOut[0]).Error()))
	oe.Add(oe, new(big.Rat).Abs(new(big.Rat).Sub(values[0].center(), new(big.Rat).SetFloat64(ll))))
	components := map[string]fixed.ErrorComponent{}
	for _, name := range []string{"input-quantization", "local-factor-evaluation", "chain-reduction", "mpc-arithmetic", "approximation", "release-conversion"} {
		components[name] = fixed.ErrorComponent{Coefficient: new(big.Rat), StandardError: new(big.Rat), Objective: new(big.Rat)}
	}
	components["solver-conditioning"] = fixed.ErrorComponent{Coefficient: ce, StandardError: see, Objective: oe}
	cert, e := fixed.Assemble(components, new(big.Rat).Abs(values[0].center()))
	if e != nil || !cert.Complete || !cert.Pass {
		t.Fatal("general Laplace complete budget", e, cert)
	}
	for _, v := range modes {
		clearValues(v)
	}
	return map[string]any{"family": m.d.Family, "structure": m.d.Structure, "n": m.n, "owners": m.d.Owners, "coefficients": coeff[:m.p], "variance_components": coeff[m.p:], "se": se[:m.p], "variance_component_se": se[m.p:], "loglik": ll, "certificate": cert, "root_certificate": root, "whole_fit_certificate": true, "conditional_mode_certificate": true, "production_release": false, "guard_integrated": false, "released_group_values": false, "test_dealer_entry": true, "chain": m.chain, "engine_peer_bytes": r.r.count.Bytes, "engine_rounds": r.r.count.Rounds, "iterations": trace, "wall_seconds": time.Since(start).Seconds()}
}
func TestOuterLaplaceFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_OUTER_LAPLACE_INPUT")
	if path == "" {
		t.Skip("explicit complete general Laplace fixture")
	}
	data, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var d outerMixedData
	if e = decodeDesignFixture(data, &d); e != nil {
		t.Fatal(e)
	}
	m := outerPrepare(t, d, 256)
	result := m.laplaceFit(t)
	b, e := json.Marshal(result)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(os.Getenv("DSVERT_P5_OUTER_LAPLACE_OUTPUT"), b, 0600); e != nil {
		t.Fatal(e)
	}
}
