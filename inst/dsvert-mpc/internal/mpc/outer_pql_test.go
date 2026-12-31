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

func (m outerMixed) glmGraph(t *testing.T, beta []*big.Rat) (*numericGraph, []int) {
	g := &numericGraph{fraction: m.fraction}
	a := generalGraph{g, t}
	rows, ys, _ := m.inputs(g)
	score := make([]int, m.p)
	I := a.zeros(m.p, m.p)
	for j := range score {
		score[j] = a.number(0)
	}
	for b, row := range rows {
		eta := a.number(0)
		for j := 0; j < m.p; j++ {
			eta = a.add(eta, a.scale(row[j], beta[j]))
		}
		eta = a.rangeOf(eta, big.NewRat(-1, 2), big.NewRat(1, 2))
		ex := outerExp(t, g, eta)
		mu, w := ex, ex
		if m.d.Family == "binomial" {
			mu = a.mul(ex, outerReciprocal(g, a.add(a.number(1), ex)))
			mu = a.rangeOf(mu, big.NewRat(1, 4), big.NewRat(3, 4))
			w = a.mul(mu, a.sub(a.number(1), mu))
		}
		delta := a.sub(ys[b], a.scale(mu, big.NewRat(int64(m.d.Repeat), 1)))
		for j := range score {
			score[j] = a.add(score[j], a.mul(row[j], delta))
			for k := 0; k <= j; k++ {
				I[j][k] = a.add(I[j][k], a.scale(a.mul(w, a.mul(row[j], row[k])), big.NewRat(int64(m.d.Repeat), 1)))
			}
		}
	}
	out := append([]int(nil), score...)
	for j := range I {
		for k := range I[j] {
			v := I[j][k]
			if k > j {
				v = I[k][j]
			}
			out = append(out, v)
		}
	}
	return fittedPrune(g, out)
}
func (m outerMixed) initialGLM(t *testing.T, r *outerSession) ([]pqlInterval, fixed.NonlinearBounds) {
	beta := make([]*big.Rat, m.p)
	for j := range beta {
		beta[j] = new(big.Rat)
	}
	coarse := m
	coarse.fraction = min(m.fraction, 256)
	fine := coarse.fraction == m.fraction
	for pass := 0; pass < 12; pass++ {
		arithmetic := coarse
		if fine {
			arithmetic = m
		}
		g, out := arithmetic.glmGraph(t, beta)
		_, v, ok := r.evaluate(g, r.inputs(len(m.entries)), nil, out, nil)
		if !ok {
			t.Fatal("PQL initial GLM")
		}
		I := make(fixed.Matrix, m.p)
		score := make([]*big.Rat, m.p)
		for j := range I {
			score[j] = outerCenter(v[j], m.fraction)
			I[j] = make([]*big.Rat, m.p)
			for k := range I {
				I[j][k] = outerCenter(v[m.p+j*m.p+k], m.fraction)
			}
		}
		inverse := fittedInverse(t, I)
		step := outerStep(t, I, score)
		size := 0.0
		for _, z := range step {
			size = math.Max(size, math.Abs(toFloat(z)))
		}
		t.Logf("PQL initial GLM pass=%d fraction=%d step=%g", pass, arithmetic.fraction, size)
		if fine && size < toFloat(fixed.ULP(m.fraction-80)) {
			me, fe := new(big.Rat), new(big.Rat)
			for j := range I {
				row := new(big.Rat)
				for k := range I {
					row.Add(row, outerErrorAt(v[m.p+j*m.p+k], I[j][k]))
				}
				if row.Cmp(me) > 0 {
					me.Set(row)
				}
				if outerErrorAt(v[j], score[j]).Cmp(fe) > 0 {
					fe.Set(outerErrorAt(v[j], score[j]))
				}
			}
			radius := fixed.ULP(100)
			margin := new(big.Rat).Mul(big.NewRat(int64(m.p), 1), radius)
			for _, v := range beta {
				margin.Add(margin, new(big.Rat).Abs(v))
			}
			if margin.Cmp(big.NewRat(1, 2)) >= 0 {
				t.Fatal("PQL initial coefficient ball")
			}
			root, e := fixed.NonlinearCertificate(I, inverse, score, me, fe, new(big.Rat).Mul(big.NewRat(int64(16*m.n*m.p*m.p), 1), radius), radius)
			if e != nil {
				t.Fatal("PQL initial GLM root", e)
			}
			out := make([]pqlInterval, m.p)
			for j := range out {
				out[j] = pqlAround(beta[j], root.Coefficient)
			}
			return out, root
		}
		if size < 1e-12 {
			fine = true
		}
		for size > .1 {
			for j := range step {
				step[j].Quo(step[j], big.NewRat(2, 1))
			}
			size /= 2
		}
		norm := new(big.Rat)
		for j := range beta {
			beta[j].Add(beta[j], step[j])
			beta[j].SetFrac(roundRat(beta[j], m.fraction), pow2(m.fraction))
			norm.Add(norm, new(big.Rat).Abs(beta[j]))
		}
		if norm.Cmp(big.NewRat(1, 2)) >= 0 {
			t.Fatal("PQL initial GLM band")
		}
	}
	t.Fatal("PQL initial GLM convergence")
	return nil, fixed.NonlinearBounds{}
}

func (m outerMixed) workingGraph(t *testing.T, beta []pqlInterval, modeErrors []*big.Rat) (*numericGraph, []int) {
	g := &numericGraph{fraction: m.fraction}
	a := generalGraph{g, t}
	rows, ys, y2 := m.inputs(g)
	modes := make([]int, m.q)
	for j := range modes {
		modes[j] = pqlGraphInput(g, len(m.entries)+j, big.NewRat(-1, 1), big.NewRat(1, 1), modeErrors[j])
	}
	dim := m.p + m.q
	A := a.zeros(dim, dim)
	rhs := make([]int, dim)
	for j := range rhs {
		rhs[j] = a.number(0)
	}
	zz := a.number(0)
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
		W := a.scale(w, big.NewRat(int64(m.d.Repeat), 1))
		delta := a.sub(ys[b], a.scale(mu, big.NewRat(int64(m.d.Repeat), 1)))
		wz := a.add(a.mul(W, eta), delta)
		residual2 := a.add(a.sub(y2[b], a.scale(a.mul(mu, ys[b]), big.NewRat(2, 1))), a.scale(a.mul(mu, mu), big.NewRat(int64(m.d.Repeat), 1)))
		zz = a.add(zz, a.add(a.add(a.mul(W, a.mul(eta, eta)), a.scale(a.mul(eta, delta), big.NewRat(2, 1))), a.mul(residual2, outerReciprocal(g, w))))
		for j := range row {
			rhs[j] = a.add(rhs[j], a.mul(row[j], wz))
			for k := 0; k <= j; k++ {
				A[j][k] = a.add(A[j][k], a.mul(W, a.mul(row[j], row[k])))
			}
		}
	}
	out := []int{}
	for j := range A {
		for k := range A[j] {
			v := A[j][k]
			if k > j {
				v = A[k][j]
			}
			out = append(out, v)
		}
	}
	out = append(out, rhs...)
	out = append(out, zz)
	return fittedPrune(g, out)
}

type outerPQLProfile struct {
	g               *numericGraph
	public, private []int
}

func (m outerMixed) profileGraph(t *testing.T, theta []*big.Rat, statsErrors []*big.Rat, radius *big.Rat) outerPQLProfile {
	dim, d := len(theta), m.p+m.q
	g := &numericGraph{fraction: m.fraction}
	a := generalGraph{g, t}
	jet := outerAlgebra{a}
	stats := make([]int, len(statsErrors))
	for j, e := range statsErrors {
		bound := big.NewRat(int64(16*m.n), 1)
		if m.d.Family == "binomial" {
			bound = big.NewRat(int64(m.n), 4)
		}
		if j >= d*d {
			bound = big.NewRat(int64(128*m.n), 1)
			if m.d.Family == "binomial" {
				bound = big.NewRat(int64(2*m.n), 1)
			}
		}
		if j == len(stats)-1 {
			bound = big.NewRat(int64(128*m.n), 1)
			if m.d.Family == "binomial" {
				bound = big.NewRat(int64(64*m.n), 1)
			}
		}
		stats[j] = pqlGraphInput(g, j, new(big.Rat).Neg(bound), bound, e)
	}
	pars, point := make([]pqlInterval, dim), make([]pqlInterval, dim)
	for j, v := range theta {
		pars[j] = pqlAround(v, radius)
		point[j] = pqlPoint(v)
	}
	P, _ := m.precision(t, pars, 0)
	P0, _ := m.precision(t, point, 0)
	K := jet.zeros(m.q, m.q)
	precision := a.zeros(m.q, m.q)
	for j := range K {
		for k := range K {
			precision[j][k] = outerParameter(g, outerPublicAround(P[j][k], P0[j][k], g.fraction).v)
			K[j][k] = jet.constant(a.add(stats[(m.p+j)*d+m.p+k], precision[j][k]))
		}
	}
	gUpper := m.covarianceUpper(pars)
	pUpper := new(big.Rat)
	for _, row := range P {
		total := new(big.Rat)
		for _, entry := range row {
			limit := new(big.Rat).Abs(entry.v.lo)
			if new(big.Rat).Abs(entry.v.hi).Cmp(limit) > 0 {
				limit.Abs(entry.v.hi)
			}
			total.Add(total, limit)
		}
		if total.Cmp(pUpper) > 0 {
			pUpper.Set(total)
		}
	}
	pUpper = rat2(ceilLog2(pUpper))
	if pUpper.Cmp(big.NewRat(64, 1)) > 0 {
		pUpper.SetInt64(64)
	}
	KI, _ := m.conditionalInverse(jet, K, false, gUpper)
	ki := a.zeros(m.q, m.q)
	for j := range ki {
		for k := range ki {
			ki[j][k] = KI[j][k].v
		}
	}
	XZ := a.zeros(m.p, m.q)
	for j := range XZ {
		for k := range XZ[j] {
			XZ[j][k] = stats[j*d+m.p+k]
		}
	}
	Zrhs := append([]int(nil), stats[d*d+m.p:d*d+d]...)
	kz := a.matVec(ki, Zrhs)
	kx := a.matMul(ki, generalTranspose(XZ))
	xxCorrection := a.matMul(XZ, kx)
	B := jet.zeros(m.p, m.p)
	rhs := make([]int, m.p)
	for j := range B {
		rhs[j] = a.sub(stats[d*d+j], a.dot(XZ[j], kz))
		for k := range B[j] {
			B[j][k] = jet.constant(a.sub(stats[j*d+k], xxCorrection[j][k]))
		}
	}
	sse := a.sub(stats[len(stats)-1], a.dot(Zrhs, kz))
	upper := big.NewRat(int64(16*m.p*m.n), 1)
	if m.d.Family == "binomial" {
		upper = big.NewRat(int64(m.p*m.n), 4)
	}
	// For Poisson, w*z^2 = exp(eta)*(eta-1)^2 + 2*y*(eta-1)
	// + y^2/exp(eta). On eta in [-5/2,5/2], the first term's
	// extrema occur at the endpoints and eta=-1,1, and are <=36.
	// The other terms are <=6 and <=64 for 0<=y<=2 and exp(eta)>=1/16.
	// Thus each working square is <=106<128 on the existing domain.
	zzUpper := big.NewRat(int64(128*m.n), 1)
	if m.d.Family == "binomial" {
		zzUpper = big.NewRat(int64(64*m.n), 1)
	}
	sqrtUpper := func(square *big.Rat) *big.Rat {
		v := big.NewRat(1, 1)
		for new(big.Rat).Mul(v, v).Cmp(square) < 0 {
			v.Mul(v, big.NewRat(2, 1))
		}
		return v
	}
	rhsBound := sqrtUpper(new(big.Rat).Mul(upper, zzUpper))
	for j := range rhs {
		rhs[j] = a.rangeOf(rhs[j], new(big.Rat).Neg(rhsBound), rhsBound)
	}
	weightInverse := big.NewRat(32, 1)
	if m.d.Family == "poisson" {
		weightInverse.SetInt64(16)
	}
	vUpper := new(big.Rat).Add(weightInverse, new(big.Rat).Mul(big.NewRat(int64(2*m.n), 1), gUpper))
	aLower := new(big.Rat).Quo(big.NewRat(int64(m.n), 16), vUpper)
	betaBound := sqrtUpper(new(big.Rat).Quo(zzUpper, aLower))
	BI, _ := jet.inverse(B, aLower, upper, false)
	bi := a.zeros(m.p, m.p)
	for j := range bi {
		for k := range bi[j] {
			bi[j][k] = BI[j][k].v
		}
	}
	beta := a.matVec(bi, rhs)
	for j := range beta {
		beta[j] = a.rangeOf(beta[j], new(big.Rat).Neg(betaBound), betaBound)
	}
	sse = a.sub(sse, a.dot(beta, rhs))
	sseUpper := new(big.Rat).Set(zzUpper)
	sse = a.rangeOf(sse, big.NewRat(int64(m.n), 64), sseUpper)
	reciprocal := outerReciprocal(g, sse)
	sigma := a.scale(sse, big.NewRat(1, int64(m.n)))
	workingResidual := a.matVec(generalTranspose(XZ), beta)
	for j := range workingResidual {
		workingResidual[j] = a.sub(Zrhs[j], workingResidual[j])
	}
	modes := a.matVec(ki, workingResidual)
	modeBound := sqrtUpper(new(big.Rat).Mul(zzUpper, gUpper))
	for j := range modes {
		modes[j] = a.rangeOf(modes[j], new(big.Rat).Neg(modeBound), modeBound)
	}
	// Let T=Z'V^-1 Z, C=X'V^-1 Z and Pz=T-C'A^-1 C. Both T and
	// Pz are positive semidefinite and bounded above by G^-1 <= pUpper I.
	KP := a.matMul(ki, precision)
	PKP := a.matMul(precision, KP)
	T := a.zeros(m.q, m.q)
	for j := range T {
		for k := range T[j] {
			T[j][k] = a.rangeOf(a.sub(precision[j][k], PKP[j][k]), new(big.Rat).Neg(pUpper), pUpper)
		}
	}
	C := a.matMul(XZ, KP)
	cBound := sqrtUpper(new(big.Rat).Mul(upper, pUpper))
	for j := range C {
		for k := range C[j] {
			C[j][k] = a.rangeOf(C[j][k], new(big.Rat).Neg(cBound), cBound)
		}
	}
	correction := a.matMul(generalTranspose(C), a.matMul(bi, C))
	Pz := a.zeros(m.q, m.q)
	for j := range Pz {
		for k := range Pz[j] {
			Pz[j][k] = a.rangeOf(a.sub(T[j][k], correction[j][k]), new(big.Rat).Neg(pUpper), pUpper)
		}
	}
	v := a.matVec(precision, modes)
	// b'G^-1 b <= SSE implies ||G^-1 b||^2 <= pUpper*SSE.
	vBound := big.NewRat(1, 1)
	for new(big.Rat).Mul(vBound, vBound).Cmp(new(big.Rat).Mul(pUpper, sseUpper)) < 0 {
		vBound.Mul(vBound, big.NewRat(2, 1))
	}
	for j := range v {
		v[j] = a.rangeOf(v[j], new(big.Rat).Neg(vBound), vBound)
	}
	type pair struct{ i, j int }
	basis := make([][]pair, dim)
	if m.d.Structure == "slope" {
		for j := 0; j < m.q; j += 2 {
			basis[0] = append(basis[0], pair{j, j})
			basis[1] = append(basis[1], pair{j + 1, j + 1})
			basis[2] = append(basis[2], pair{j, j + 1}, pair{j + 1, j})
		}
	} else {
		for j := 0; j < m.q; j++ {
			k := 0
			if j >= m.na {
				k = 1
			}
			basis[k] = append(basis[k], pair{j, j})
		}
	}
	u := a.zeros(dim, m.q)
	s1, gradient := make([]int, dim), make([]int, dim)
	for j := range basis {
		s1[j], gradient[j] = a.number(0), a.number(0)
		for _, b := range basis[j] {
			u[j][b.i] = a.add(u[j][b.i], v[b.j])
			gradient[j] = a.add(gradient[j], T[b.i][b.j])
			s1[j] = a.add(s1[j], a.mul(v[b.i], v[b.j]))
		}
		gradient[j] = a.sub(gradient[j], a.scale(a.mul(s1[j], reciprocal), big.NewRat(int64(m.n), 1)))
	}
	// Exact ML profile identities: S_j=-v'G_j v and
	// S_jk=2 v'G_j Pz G_k v. No differentiation of a factorization.
	projected := a.matMul(u, Pz)
	scaled := make([]int, dim)
	for j := range scaled {
		scaled[j] = a.mul(s1[j], reciprocal)
	}
	H := a.zeros(dim, dim)
	for j := range H {
		for k := 0; k <= j; k++ {
			left, right := []int{}, []int{}
			for _, b := range basis[j] {
				for _, c := range basis[k] {
					left = append(left, T[b.j][c.i])
					right = append(right, T[c.j][b.i])
				}
			}
			tr := a.dot(left, right)
			second := a.dot(projected[j], u[k])
			term := a.sub(a.scale(a.mul(second, reciprocal), big.NewRat(2, 1)), a.mul(scaled[j], scaled[k]))
			H[j][k] = a.sub(a.scale(term, big.NewRat(int64(m.n), 1)), tr)
			H[k][j] = H[j][k]
		}
	}
	public := append([]int(nil), gradient...)
	for _, row := range H {
		public = append(public, row...)
	}
	public = append(public, beta...)
	for _, v := range pars {
		public = append(public, a.mul(sigma, outerParameter(g, v)))
	}
	public = append(public, sigma)
	for j := range beta {
		public = append(public, a.scale(a.mul(sigma, bi[j][j]), big.NewRat(int64(m.n), int64(m.n-m.p))))
	}
	all := append(append([]int(nil), modes...), public...)
	pruned, remapped := fittedPrune(g, all)
	return outerPQLProfile{pruned, remapped[m.q:], remapped[:m.q]}
}

func (m outerMixed) stopGraph(t *testing.T, oldBeta, newBeta []pqlInterval, oldErrors, newErrors []*big.Rat) (*numericGraph, []int) {
	g := &numericGraph{fraction: m.fraction}
	a := generalGraph{g, t}
	rows, _, _ := m.inputs(g)
	oldMode, newMode := make([]int, m.q), make([]int, m.q)
	for j := range oldMode {
		oldMode[j] = pqlGraphInput(g, len(m.entries)+j, big.NewRat(-1, 1), big.NewRat(1, 1), oldErrors[j])
		newMode[j] = pqlGraphInput(g, len(m.entries)+m.q+j, big.NewRat(-1, 1), big.NewRat(1, 1), newErrors[j])
	}
	criterion := a.number(0)
	for _, row := range rows {
		oldEta, newEta := a.number(0), a.number(0)
		for j := 0; j < m.p; j++ {
			oldEta = a.add(oldEta, a.mul(row[j], outerParameter(g, oldBeta[j])))
			newEta = a.add(newEta, a.mul(row[j], outerParameter(g, newBeta[j])))
		}
		for j := range oldMode {
			oldEta = a.add(oldEta, a.mul(row[m.p+j], oldMode[j]))
			newEta = a.add(newEta, a.mul(row[m.p+j], newMode[j]))
		}
		delta := a.sub(newEta, oldEta)
		v := a.sub(a.mul(delta, delta), a.scale(a.mul(newEta, newEta), big.NewRat(1, 1000000)))
		criterion = a.add(criterion, a.scale(v, big.NewRat(int64(m.d.Repeat), 1)))
	}
	return fittedPrune(g, []int{criterion})
}

func (m outerMixed) pqlFit(t *testing.T) map[string]any {
	start := time.Now()
	r := newOuterSession(t, m.d.Owners, m.fraction, m.entries, m.inputFractions())
	defer r.r.Close()
	dim := 2
	if m.d.Structure == "slope" {
		dim = 3
	}
	beta, initialRoot := m.initialGLM(t, r)
	initialBeta := make([]float64, len(beta))
	for j, v := range beta {
		initialBeta[j] = toFloat(outerCenter(v, m.fraction))
	}
	modes := make([][]value, m.d.Owners)
	errors := make([]*big.Rat, m.q)
	for j := range errors {
		errors[j] = new(big.Rat)
	}
	for o, s := range r.r.sessions {
		modes[o] = make([]value, m.q)
		for j := range modes[o] {
			modes[o][j] = s.public(new(big.Int))
		}
	}
	trace := []map[string]any{}
	theta := make([]*big.Rat, dim)
	for j := range theta {
		theta[j] = new(big.Rat)
		if j < 2 {
			theta[j].Set(m.covarianceStart())
		}
	}
	var variances, covariance []pqlInterval
	stopped := false
	initialFraction := m.fraction
	for pass := 0; pass < 10; pass++ {
		// Later members of the finite sequence need fewer arithmetic bits.
		// Rescale only protected retained modes, preserving their complete
		// propagated enclosures. Every root and final budget is still checked.
		nextFraction := uint(256)
		if uint(128*pass)+nextFraction < initialFraction {
			nextFraction = initialFraction - uint(128*pass)
		}
		if nextFraction < m.fraction {
			reduced := &numericGraph{fraction: nextFraction}
			out := make([]int, m.q)
			for j := range out {
				b, e := fixed.New(big.NewRat(-1, 1), big.NewRat(1, 1), errors[j], m.fraction)
				if e != nil {
					t.Fatal(e)
				}
				input := reduced.node(numericNode{op: "input", a: j, bound: b})
				out[j] = reduced.cut(input, nextFraction)
				errors[j] = reduced.bound(out[j]).Error()
			}
			nextModes, _, ok := r.evaluate(reduced, modes, out, nil, nil)
			if !ok {
				t.Fatal("PQL retained mode rescaling")
			}
			for _, z := range modes {
				clearValues(z)
			}
			modes, m.fraction = nextModes, nextFraction
		}
		previous := beta
		previousErrors := errors
		g, out := m.workingGraph(t, beta, errors)
		inputs := r.inputs(len(m.entries))
		for o := range inputs {
			inputs[o] = append(inputs[o], modes[o]...)
		}
		stats, _, ok := r.evaluate(g, inputs, out, nil, nil)
		if !ok {
			t.Fatal("PQL working moments")
		}
		statsErrors := make([]*big.Rat, len(out))
		for j, node := range out {
			statsErrors[j] = g.bound(node).Error()
		}
		// Early optimization does not need the final sequence precision.
		// Make a protected rounded copy; the full moments remain live and are
		// used again before any working-fit certificate or update is accepted.
		coarse := m
		coarse.fraction = min(m.fraction, 256)
		coarseStats, coarseErrors := stats, statsErrors
		fine := coarse.fraction == m.fraction
		if !fine {
			reduced := &numericGraph{fraction: coarse.fraction}
			reducedOut := make([]int, len(out))
			coarseErrors = make([]*big.Rat, len(out))
			for j, node := range out {
				input := reduced.node(numericNode{op: "input", a: j, bound: g.bound(node)})
				reducedOut[j] = reduced.cut(input, coarse.fraction)
				coarseErrors[j] = reduced.bound(reducedOut[j]).Error()
			}
			coarseStats, _, ok = r.evaluate(reduced, stats, reducedOut, nil, nil)
			if !ok {
				t.Fatal("PQL coarse working moments")
			}
		}
		var prof outerPQLProfile
		var v []pqlInterval
		var next [][]value
		var info fixed.Matrix
		converged := false
		for iter := 0; iter < 24; iter++ {
			arithmetic, working, workingErrors := coarse, coarseStats, coarseErrors
			if fine {
				arithmetic, working, workingErrors = m, stats, statsErrors
			}
			prof = arithmetic.profileGraph(t, theta, workingErrors, new(big.Rat))
			if next != nil {
				for _, z := range next {
					clearValues(z)
				}
			}
			next, v, ok = r.evaluate(prof.g, working, prof.private, prof.public, nil)
			if !ok {
				t.Fatal("PQL ML profile")
			}
			info = make(fixed.Matrix, dim)
			score := make([]*big.Rat, dim)
			for j := range info {
				score[j] = new(big.Rat).Neg(outerCenter(v[j], m.fraction))
				info[j] = make([]*big.Rat, dim)
				for k := range info {
					info[j][k] = outerCenter(v[dim+j*dim+k], m.fraction)
				}
			}
			step := outerStep(t, info, score)
			size := 0.0
			for _, x := range step {
				size = math.Max(size, math.Abs(toFloat(x)))
			}
			t.Logf("general PQL pass=%d ML=%d fraction=%d step=%g elapsed=%g", pass, iter, arithmetic.fraction, size, time.Since(start).Seconds())
			covered := fine && size < 1e-16 && outerPositive(info) && size <= toFloat(outerScoreNoise(t, info, v[:dim], m.fraction))
			if fine && (size < toFloat(fixed.ULP(m.fraction-64)) || covered) {
				converged = true
				break
			}
			if size < 1e-8 {
				fine = true
			}
			for tries := 0; ; tries++ {
				candidate := make([]*big.Rat, m.p+dim)
				for j := 0; j < m.p; j++ {
					candidate[j] = new(big.Rat)
				}
				for j := range theta {
					candidate[m.p+j] = new(big.Rat).Add(theta[j], step[j])
				}
				if size < .15 && m.parameterPoint(candidate) {
					theta = candidate[m.p:]
					break
				}
				if tries == 100 {
					t.Fatal("PQL covariance step leaves domain")
				}
				for j := range step {
					step[j].Quo(step[j], big.NewRat(2, 1))
				}
				size /= 2
			}
			for j := range theta {
				theta[j].SetFrac(roundRat(theta[j], m.fraction), pow2(m.fraction))
			}
		}
		if !converged || prof.g.fraction != m.fraction || !outerPositive(info) {
			t.Fatal("PQL working covariance root not reached")
		}
		inverse := fittedInverse(t, info)
		score := make([]*big.Rat, dim)
		fe, radius := new(big.Rat), new(big.Rat)
		for j := range score {
			score[j] = outerCenter(v[j], m.fraction)
			if outerErrorAt(v[j], score[j]).Cmp(fe) > 0 {
				fe.Set(outerErrorAt(v[j], score[j]))
			}
		}
		for _, row := range inverse {
			x := new(big.Rat)
			for j, c := range row {
				x.Add(x, new(big.Rat).Mul(c, score[j]))
			}
			x.Abs(x)
			if x.Cmp(radius) > 0 {
				radius.Set(x)
			}
		}
		radius.Add(radius, new(big.Rat).Mul(geeMatrixNorm(inverse), fe))
		radius.Mul(radius, big.NewRat(4, 1))
		if radius.Cmp(fixed.ULP(m.fraction-40)) < 0 {
			radius.Set(fixed.ULP(m.fraction - 40))
		}
		radius = laplaceGraphError(prof.g, radius)
		box := m.profileGraph(t, theta, statsErrors, radius)
		matrixError := new(big.Rat)
		for j := 0; j < dim; j++ {
			row := new(big.Rat)
			for k := 0; k < dim; k++ {
				ix := dim + j*dim + k
				row.Add(row, new(big.Rat).Add(prof.g.bound(prof.public[ix]).Error(), new(big.Rat).Mul(big.NewRat(2, 1), box.g.bound(box.public[ix]).Error())))
			}
			if row.Cmp(matrixError) > 0 {
				matrixError.Set(row)
			}
		}
		root, e := fixed.NonlinearCertificate(info, inverse, score, matrixError, fe, new(big.Rat), radius)
		if e != nil {
			t.Fatal("PQL ML whole-ball certificate", e, "radius", toFloat(radius), "Hessian error", toFloat(matrixError))
		}
		t.Logf("PQL working root pass=%d certified radius=%g coefficient_error=%g elapsed=%g", pass, toFloat(radius), toFloat(root.Coefficient), time.Since(start).Seconds())
		off := dim + dim*dim
		enclosed := make([]pqlInterval, len(v)-off)
		for j := range enclosed {
			ix := off + j
			enclosed[j] = pqlAround(outerCenter(v[ix], m.fraction), new(big.Rat).Add(prof.g.bound(prof.public[ix]).Error(), new(big.Rat).Mul(big.NewRat(2, 1), box.g.bound(box.public[ix]).Error())))
		}
		beta = enclosed[:m.p]
		variances = enclosed[m.p : m.p+dim+1]
		covariance = enclosed[m.p+dim+1:]
		errors = make([]*big.Rat, m.q)
		for j := range errors {
			errors[j] = new(big.Rat).Add(prof.g.bound(prof.private[j]).Error(), new(big.Rat).Mul(big.NewRat(2, 1), box.g.bound(box.private[j]).Error()))
		}
		norm := new(big.Rat)
		for _, v := range beta {
			x := new(big.Rat).Abs(v.lo)
			if new(big.Rat).Abs(v.hi).Cmp(x) > 0 {
				x.Abs(v.hi)
			}
			norm.Add(norm, x)
		}
		if norm.Cmp(big.NewRat(1, 2)) >= 0 {
			t.Fatal("PQL coefficient enclosure leaves predictor domain")
		}
		domain := &numericGraph{fraction: m.fraction}
		conditions := make([]outerCondition, m.q)
		for j, node := range prof.private {
			b := prof.g.bound(node)
			lo, hi := b.Range()
			v := pqlGraphInput(domain, j, new(big.Rat).Sub(lo, b.Error()), new(big.Rat).Add(hi, b.Error()), errors[j])
			conditions[j] = outerCondition{v, big.NewRat(-7, 8), big.NewRat(7, 8)}
		}
		if _, _, ok := r.evaluate(domain, next, nil, nil, conditions); !ok {
			t.Fatal("PQL conditional predictor enclosure leaves domain")
		}
		g, out = m.stopGraph(t, previous, beta, previousErrors, errors)
		inputs = r.inputs(len(m.entries))
		for o := range inputs {
			inputs[o] = append(append(inputs[o], modes[o]...), next[o]...)
		}
		_, decision, ok := r.evaluate(g, inputs, nil, out, nil)
		if !ok {
			t.Fatal("PQL stopping evaluation")
		}
		if decision[0].lo.Sign() <= 0 && decision[0].hi.Sign() >= 0 {
			t.Fatal("PQL stopping decision unresolved")
		}
		stopped = decision[0].hi.Sign() < 0
		trace = append(trace, map[string]any{"coefficients": func() []float64 {
			z := make([]float64, len(beta))
			for j, v := range beta {
				z[j] = toFloat(outerCenter(v, m.fraction))
			}
			return z
		}(), "variance_components": func() []float64 {
			z := make([]float64, len(variances))
			for j, v := range variances {
				z[j] = toFloat(outerCenter(v, m.fraction))
			}
			return z
		}(), "pass": pass, "fraction_bits": m.fraction, "working_fit_certificate": true, "root_certificate": root, "stopping_decision_certified": true, "stopped": stopped, "criterion_lower": decision[0].lo, "criterion_upper": decision[0].hi})
		for _, z := range modes {
			clearValues(z)
		}
		for _, z := range stats {
			clearValues(z)
		}
		if coarse.fraction < m.fraction {
			for _, z := range coarseStats {
				clearValues(z)
			}
		}
		modes = next
		if stopped {
			break
		}
	}
	if !stopped {
		t.Fatal("PQL finite sequence reached the iteration limit")
	}
	coeff, varOut, se := make([]float64, m.p), make([]float64, len(variances)), make([]float64, m.p)
	ce, see := new(big.Rat), new(big.Rat)
	for j, v := range beta {
		coeff[j] = toFloat(outerCenter(v, m.fraction))
		ce.Add(ce, outerErrorAt(v, new(big.Rat).SetFloat64(coeff[j])))
		if covariance[j].lo.Sign() <= 0 {
			t.Fatal("PQL reported variance")
		}
		se[j] = math.Sqrt(toFloat(covariance[j].center()))
		z := new(big.Rat).SetFloat64(se[j])
		see.Add(see, new(big.Rat).Quo(outerErrorAt(covariance[j], new(big.Rat).Mul(z, z)), z))
	}
	for j, v := range variances {
		varOut[j] = toFloat(outerCenter(v, m.fraction))
		ce.Add(ce, outerErrorAt(v, new(big.Rat).SetFloat64(varOut[j])))
	}
	components := map[string]fixed.ErrorComponent{}
	for _, name := range []string{"input-quantization", "local-factor-evaluation", "chain-reduction", "mpc-arithmetic", "approximation", "release-conversion"} {
		components[name] = fixed.ErrorComponent{Coefficient: new(big.Rat), StandardError: new(big.Rat), Objective: new(big.Rat)}
	}
	components["solver-conditioning"] = fixed.ErrorComponent{Coefficient: ce, StandardError: see, Objective: new(big.Rat)}
	cert, e := fixed.Assemble(components, new(big.Rat))
	if e != nil || !cert.Complete || !cert.Pass {
		t.Fatal("PQL sequence complete budget", e, cert)
	}
	for _, z := range modes {
		clearValues(z)
	}
	return map[string]any{"family": m.d.Family, "structure": m.d.Structure, "n": m.n, "owners": m.d.Owners, "coefficients": coeff, "variance_components": varOut, "se": se, "loglik": nil, "objective_defined": false, "certificate": cert, "whole_fit_certificate": true, "sequence_certificate": true, "initial_glm_certificate": initialRoot, "initial_coefficients": initialBeta, "production_release": false, "guard_integrated": false, "released_group_values": false, "test_dealer_entry": true, "chain": m.chain, "engine_peer_bytes": r.r.count.Bytes, "engine_rounds": r.r.count.Rounds, "iterations": trace, "wall_seconds": time.Since(start).Seconds()}
}
func outerPQLFraction(family, structure string) uint {
	if family == "poisson" {
		if structure == "crossed" {
			return 832
		}
		return 768
	}
	return 640
}

func TestOuterPQLFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_OUTER_PQL_INPUT")
	if path == "" {
		t.Skip("explicit complete general PQL fixture")
	}
	data, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var d outerMixedData
	if e = decodeDesignFixture(data, &d); e != nil {
		t.Fatal(e)
	}
	d.Kind = "pql"
	m := outerPrepare(t, d, outerPQLFraction(d.Family, d.Structure))
	result := m.pqlFit(t)
	b, e := json.Marshal(result)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(os.Getenv("DSVERT_P5_OUTER_PQL_OUTPUT"), b, 0600); e != nil {
		t.Fatal(e)
	}
}

func TestOuterGraphPreflight(t *testing.T) {
	for _, test := range []struct{ family, structure string }{{"binomial", "slope"}, {"binomial", "crossed"}, {"poisson", "slope"}, {"poisson", "crossed"}} {
		family, structure := test.family, test.structure
		t.Run(family+"/"+structure, func(t *testing.T) {
			m := outerMixed{d: outerMixedData{mixedDesign: mixedDesign{Structure: structure}, Family: family, Repeat: 53}, n: 477, p: 2, q: 6, na: 3, blocks: 9, width: 10, fraction: 256, inputFraction: 3}
			if structure == "crossed" {
				m.nb = 2
				m.q = 5
				m.width = 9
				m.n = 432
				m.blocks = 18
				m.d.Repeat = 24
			}
			m.entries = make([]*big.Int, m.blocks*m.width)
			theta := []*big.Rat{new(big.Rat), new(big.Rat), big.NewRat(1, 8), big.NewRat(1, 8)}
			if structure == "slope" {
				theta = append(theta, big.NewRat(1, 32))
			}
			check := func(t *testing.T, g *numericGraph, out []int) {
				if g.err != nil {
					t.Fatal(g.err)
				}
				maximum := new(big.Rat)
				for _, v := range out {
					if g.bound(v).Error().Cmp(maximum) > 0 {
						maximum.Set(g.bound(v).Error())
					}
				}
				t.Logf("nodes=%d maximum error=%g", len(g.nodes), toFloat(maximum))
				if maximum.Cmp(big.NewRat(1, 1000000000)) >= 0 {
					t.Fatal("outer preflight precision", toFloat(maximum))
				}
			}
			t.Run("laplace", func(t *testing.T) {
				errs := make([]*big.Rat, m.q)
				for j := range errs {
					errs[j] = fixed.ULP(201)
				}
				g, out := m.laplaceGraph(t, theta, errs, fixed.ULP(195), true)
				check(t, g, out)
			})
			t.Run("pql", func(t *testing.T) {
				m.fraction = outerPQLFraction(family, structure)
				d := m.p + m.q
				se := make([]*big.Rat, d*d+d+1)
				for j := range se {
					se[j] = fixed.ULP(m.fraction - 40)
				}
				p := m.profileGraph(t, theta[m.p:], se, fixed.ULP(195))
				check(t, p.g, p.public)
			})
		})
	}
}
