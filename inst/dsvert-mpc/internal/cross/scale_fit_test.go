//go:build dsvert_p5_test

package cross

// Tests-only client calculations consume total enclosures, never slot values.
import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"math/bits"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

func sradd(a, b *big.Rat) *big.Rat { return new(big.Rat).Add(a, b) }
func srsub(a, b *big.Rat) *big.Rat { return new(big.Rat).Sub(a, b) }
func srmul(a, b *big.Rat) *big.Rat { return new(big.Rat).Mul(a, b) }
func srdiv(a, b *big.Rat) *big.Rat { return new(big.Rat).Quo(a, b) }
func srabs(a *big.Rat) *big.Rat    { return new(big.Rat).Abs(a) }
func srfloat(a *big.Rat) float64   { v, _ := a.Float64(); return v }
func srmax(a, b *big.Rat) *big.Rat {
	if a.Cmp(b) > 0 {
		return a
	}
	return b
}
func srnorm(a fixed.Matrix) *big.Rat {
	v := scaleRat(0)
	for _, row := range a {
		s := scaleRat(0)
		for _, x := range row {
			s.Add(s, srabs(x))
		}
		v = srmax(v, s)
	}
	return v
}
func srproduct(a, b fixed.Matrix) fixed.Matrix {
	v := make(fixed.Matrix, len(a))
	for i := range v {
		v[i] = make([]*big.Rat, len(b[0]))
		for j := range v[i] {
			v[i][j] = scaleRat(0)
			for k := range b {
				v[i][j].Add(v[i][j], srmul(a[i][k], b[k][j]))
			}
		}
	}
	return v
}
func srinverse(a fixed.Matrix) (fixed.Matrix, error) {
	n := len(a)
	v := make(fixed.Matrix, n)
	for i := range v {
		v[i] = make([]*big.Rat, 2*n)
		for j := range v[i] {
			v[i][j] = scaleRat(0)
			if j < n {
				v[i][j].Set(a[i][j])
			}
		}
		v[i][n+i].SetInt64(1)
	}
	for j := 0; j < n; j++ {
		pivot := j
		for i := j + 1; i < n; i++ {
			if srabs(v[i][j]).Cmp(srabs(v[pivot][j])) > 0 {
				pivot = i
			}
		}
		if v[pivot][j].Sign() == 0 {
			return nil, fmt.Errorf("singular public equation Jacobian")
		}
		v[j], v[pivot] = v[pivot], v[j]
		c := new(big.Rat).Set(v[j][j])
		for k := j; k < 2*n; k++ {
			v[j][k].Quo(v[j][k], c)
		}
		for i := 0; i < n; i++ {
			if i == j {
				continue
			}
			c = new(big.Rat).Set(v[i][j])
			for k := j; k < 2*n; k++ {
				v[i][k].Sub(v[i][k], srmul(c, v[j][k]))
			}
		}
	}
	out := make(fixed.Matrix, n)
	for i := range out {
		out[i] = v[i][n:]
	}
	return out, nil
}
func srtotals(v []ScaleTotal) ([]*big.Rat, *big.Rat) {
	x := make([]*big.Rat, len(v))
	e := scaleRat(0)
	for j, a := range v {
		x[j] = a.Value
		e = srmax(e, a.Error)
	}
	return x, e
}
func srmatrix(v [][]ScaleTotal) (fixed.Matrix, *big.Rat) {
	x := make(fixed.Matrix, len(v))
	e := scaleRat(0)
	for i, row := range v {
		x[i] = make([]*big.Rat, len(row))
		r := scaleRat(0)
		for j, a := range row {
			x[i][j] = a.Value
			r.Add(r, a.Error)
		}
		e = srmax(e, r)
	}
	return x, e
}
func srmatvec(a fixed.Matrix, x []*big.Rat) []*big.Rat {
	v := make([]*big.Rat, len(a))
	for i, row := range a {
		v[i] = scaleRat(0)
		for j, c := range row {
			v[i].Add(v[i], srmul(c, x[j]))
		}
	}
	return v
}
func srvecnorm(x []*big.Rat) *big.Rat {
	v := scaleRat(0)
	for _, a := range x {
		v = srmax(v, srabs(a))
	}
	return v
}

// Whole-fit public precision seed. Every final total carries the graph's actual
// bound; a failed certificate increases precision and starts a fresh session.
// Neither the R estimate nor an observed discrepancy enters this selection.
func scaleFitPlan(d scaleData, refinement uint) ScalePlan {
	n, p := len(d.Y), len(d.ColumnOwners)
	q := p * max(1, d.Classes-1)
	fraction := uint(80+bits.Len(uint(max(1, n*q*q)))) + refinement*32
	if d.Family != "multinomial" {
		if scaleGaussianComplete(d) > 0 {
			fraction += 32
		} else {
			fraction += 96
		}
	}
	if d.Family == "binomial" {
		fraction += 32
	}
	work := uint64(n) * uint64(100000+1000*q*q)
	magnitude := uint(64 + bits.Len(uint(n)))
	if d.Family == "binomial" {
		magnitude += fraction
	}
	return ScalePlan{d.Owners, fraction, magnitude, work}
}

// Tighten exp's ideal range from the PUBLIC coefficient/design band. Local
// evaluation and product errors are retained. Taylor bounds cover endpoints.
func scaleExpRange(t *testing.T, f *ScaleFixture, v ScaleValue, band *big.Rat) ScaleValue {
	b := int(math.Ceil(srfloat(band)))
	if b < 1 {
		b = 1
	}
	e := srmul(scaleRat(2), fixed.ULP(f.Plan.Fraction))
	lo := srsub(scaleExpLocal(t, new(big.Rat).Neg(band), b, f.Plan.Fraction), e)
	hi := sradd(scaleExpLocal(t, band, b, f.Plan.Fraction), e)
	v.bound = scaleBound(t, lo, hi, v.bound.Error(), f.Plan.Fraction)
	return v
}

// Public atanh series, with analytic geometric tail. This final-only objective
// adds no per-person opening or data-dependent schedule.
func scaleLog(t *testing.T, f *ScaleFixture, d ScaleValue) ScaleValue {
	lo, hi := d.bound.Range()
	c := srdiv(sradd(lo, hi), scaleRat(2))
	den := f.Add(t, d, f.Constant(t, c, d.Len()))
	dl, dh := den.bound.Range()
	w, _ := f.Reciprocal(t, den, dl, dh, srmul(scaleRat(4096), fixed.ULP(f.Plan.Fraction)))
	z := f.Mul(t, f.Sub(t, d, f.Constant(t, c, d.Len())), w)
	r := srmax(srabs(srdiv(srsub(lo, c), sradd(lo, c))), srabs(srdiv(srsub(hi, c), sradd(hi, c))))
	z.bound = scaleBound(t, new(big.Rat).Neg(r), r, z.bound.Error(), f.Plan.Fraction)
	power := new(big.Rat).Set(r)
	rr := srmul(r, r)
	terms := 0
	tail := scaleRat(1)
	for tail.Cmp(fixed.ULP(f.Plan.Fraction/2)) > 0 {
		terms++
		power.Mul(power, rr)
		tail = srdiv(srmul(scaleRat(2), power), srmul(scaleRat(int64(2*terms+1)), srsub(scaleRat(1), rr)))
	}
	z2 := f.Mul(t, z, z)
	a := f.Constant(t, big.NewRat(1, int64(2*terms-1)), d.Len())
	for j := terms - 2; j >= 0; j-- {
		a = f.Add(t, f.Mul(t, a, z2), f.Constant(t, big.NewRat(1, int64(2*j+1)), d.Len()))
	}
	a = f.Scale(t, f.Mul(t, a, z), scaleRat(2))
	// log(c) is public; use the same exact atanh identity and tail.
	u := srdiv(srsub(c, scaleRat(1)), sradd(c, scaleRat(1)))
	u2 := srmul(u, u)
	term := new(big.Rat).Set(u)
	lc := scaleRat(0)
	ce := scaleRat(1)
	for j := 0; ce.Cmp(fixed.ULP(f.Plan.Fraction)) > 0; j++ {
		lc.Add(lc, srdiv(srmul(scaleRat(2), term), scaleRat(int64(2*j+1))))
		term.Mul(term, u2)
		ce = srdiv(srmul(scaleRat(2), srabs(term)), srmul(scaleRat(int64(2*j+3)), srsub(scaleRat(1), u2)))
	}
	a = f.Add(t, a, f.Constant(t, lc, d.Len()))
	l, h := a.bound.Range()
	a.bound = scaleBound(t, l, h, sradd(a.bound.Error(), sradd(tail, ce)), f.Plan.Fraction)
	return a
}

func scaleMultiFinish(t *testing.T, d scaleData, r map[string]any) (map[string]any, error) {
	score, se := srtotals(r["score"].([]ScaleTotal))
	I, ie := srmatrix(r["information"].([][]ScaleTotal))
	B, err := srinverse(I)
	if err != nil {
		return nil, err
	}
	n, q := len(d.Y), len(score)
	eta := sradd(srvecnorm(srmatvec(B, score)), srmul(srnorm(B), se))
	radius := srmax(srmul(scaleRat(4), eta), fixed.ULP(100))
	// Third derivatives of log-sum-exp: bounded centered one-hot design products.
	L := scaleRat(int64(8 * n * q * q))
	root, err := fixed.NonlinearCertificate(I, B, score, ie, se, srmul(L, radius), radius)
	if err != nil {
		return nil, err
	}
	ll := r["loglik"].(ScaleTotal)
	oe, err := fixed.NonlinearObjectiveError(score, srmul(scaleRat(int64(q)), se), scaleRat(int64(4*n*q*q)), root.Coefficient, ll.Error)
	if err != nil {
		return nil, err
	}
	beta, stderr := make([]float64, q), make([]float64, q)
	ce, see := new(big.Rat).Set(root.Coefficient), new(big.Rat).Set(root.StandardError)
	for j, b := range d.betaRats() {
		beta[j] = srfloat(b)
		ce = srmax(ce, sradd(root.Coefficient, srabs(srsub(b, new(big.Rat).SetFloat64(beta[j])))))
		if B[j][j].Sign() <= 0 {
			return nil, fmt.Errorf("nonpositive variance")
		}
		stderr[j] = math.Sqrt(srfloat(B[j][j]))
		z := new(big.Rat).SetFloat64(stderr[j])
		see = srmax(see, sradd(root.StandardError, srdiv(srabs(srsub(srmul(z, z), B[j][j])), z)))
	}
	objective := srfloat(ll.Value)
	oe.Add(oe, srabs(srsub(ll.Value, new(big.Rat).SetFloat64(objective))))
	components := map[string]fixed.ErrorComponent{}
	for _, name := range []string{"input-quantization", "local-factor-evaluation", "chain-reduction", "mpc-arithmetic", "approximation", "release-conversion"} {
		components[name] = fixed.ErrorComponent{Coefficient: scaleRat(0), StandardError: scaleRat(0), Objective: scaleRat(0)}
	}
	// All evaluator contributions are already propagated together into the root.
	components["solver-conditioning"] = fixed.ErrorComponent{Coefficient: ce, StandardError: see, Objective: oe}
	cert, err := fixed.Assemble(components, srabs(ll.Value))
	if err != nil {
		return nil, err
	}
	if !cert.Pass {
		return nil, fmt.Errorf("whole multinomial certificate requires refinement: %g %g %g", srfloat(ce), srfloat(see), srfloat(oe))
	}
	return map[string]any{"coefficients": beta, "se": stderr, "loglik": objective, "certificate": cert, "root_certificate": root, "whole_fit_certificate": true, "guard_integrated": false, "production_release": false}, nil
}

// Continuations retain only public solver state and accumulated measurements.
// A new process always creates fresh keys, masks and shares from the inputs.
type scaleFinalState struct {
	Row, BreadRow, Class, Probe, Chunks int
	Score                               []ScaleTotal
	Information, Bread, Meat            [][]ScaleTotal
	Loglik                              ScaleTotal
	F                                   []*big.Rat
	Error                               *big.Rat
	J                                   fixed.Matrix
	JE                                  *big.Rat
}
type scaleFitState struct {
	Final                  *scaleFinalState
	InformationEvaluations int
	Input, Binary          string
	Refinement             uint
	Pass                   int
	ScoreNext              int
	Score                  []ScaleTotal
	Theta                  []*big.Rat
	J                      fixed.Matrix
	Previous, Step         []*big.Rat
	Trace                  []map[string]any
	Cost                   GuardCost
	Cuts, Totals           uint64
	Seconds                float64
}

func scaleStateIdentity(t *testing.T, d scaleData) (string, string) {
	raw, e := json.Marshal(d)
	fixtureRequire(t, e)
	input := fmt.Sprintf("%x", sha256.Sum256(raw))
	path, e := os.Executable()
	fixtureRequire(t, e)
	raw, e = os.ReadFile(path)
	fixtureRequire(t, e)
	return input, fmt.Sprintf("%x", sha256.Sum256(raw))
}
func scaleCostAdd(a, b GuardCost) GuardCost {
	return GuardCost{a.Bytes + b.Bytes, a.Uploads + b.Uploads, a.Returns + b.Returns, a.Rounds + b.Rounds, a.Masks + b.Masks}
}

// Broyden's score-only iteration. The initial matrix is a public scale, not
// released information. Final information and likelihood are requested once.
func scaleFit(t *testing.T, d scaleData) map[string]any {
	start := time.Now()
	p := len(d.ColumnOwners)
	q := p * max(1, d.Classes-1)
	if d.Family != "multinomial" {
		q = p + 1
		switch d.Correlation {
		case "exchangeable", "ar1":
			q++
		case "unstructured":
			T := 0
			for _, w := range d.Wave {
				T = max(T, w+1)
			}
			q += T * (T - 1) / 2
		}
	}
	statePath := os.Getenv("DSVERT_SCALE_FIT_STATE")
	limit, _ := strconv.Atoi(os.Getenv("DSVERT_SCALE_FIT_PASSES"))
	if unitLive() {
		statePath, limit = "", 0
	}
	cap := 100
	if v := os.Getenv("DSVERT_SCALE_FIT_CAP"); v != "" {
		var err error
		cap, err = strconv.Atoi(v)
		if err != nil || cap < 1 || cap > 100 {
			t.Fatal("invalid public fit iteration cap")
		}
	}
	if limit < 0 {
		t.Fatal("negative continuation budget")
	}
	state := scaleFitState{}
	state.Input, state.Binary = scaleStateIdentity(t, d)
	if statePath != "" {
		raw, e := os.ReadFile(statePath)
		if e == nil {
			var saved scaleFitState
			fixtureRequire(t, json.Unmarshal(raw, &saved))
			if saved.Input != state.Input || saved.Binary != state.Binary {
				t.Fatal("continuation input or executable changed")
			}
			state = saved
		} else if !os.IsNotExist(e) {
			t.Fatal(e)
		}
	}
	var last string
	for refinement := state.Refinement; refinement < 3; refinement++ {
		plan := scaleFitPlan(d, refinement)
		terms := max(2, (len(d.Y)+8191)/8192)
		if d.Family == "binomial" {
			terms = max(terms, int(plan.Fraction))
		}
		f := NewScaleFixture(t, plan, terms, 1)
		theta := make([]*big.Rat, q)
		J := make(fixed.Matrix, q)
		for j := range J {
			theta[j] = scaleRat(0)
			J[j] = make([]*big.Rat, q)
			for k := range J[j] {
				J[j][k] = scaleRat(0)
			}
			J[j][j] = big.NewRat(int64(len(d.Y)), int64(max(2, d.Classes)*3))
		}
		if d.Family != "multinomial" {
			for j := 0; j < p; j++ {
				J[j][j] = scaleRat(int64(len(d.Y)))
				if d.Family == "binomial" {
					J[j][j].Quo(J[j][j], scaleRat(4))
				}
			}
			theta[p] = scaleRat(1)
			J[p][p] = scaleRat(int64(len(d.Y)))
			T := 1
			for _, w := range d.Wave {
				T = max(T, w+1)
			}
			for j := p + 1; j < q; j++ {
				J[j][j] = big.NewRat(int64(len(d.Y)), int64(T))
				if d.Correlation == "exchangeable" {
					J[j][j] = scaleRat(int64(len(d.Y) * (T - 1)))
				} else if d.Correlation == "ar1" {
					J[j][j] = big.NewRat(int64(len(d.Y)*(T-1)), int64(T))
				}
			}
		} else {
			// W(0) is public. This seed uses only n,K and a public design scale.
			for c := 0; c < d.Classes-1; c++ {
				for e := 0; e < d.Classes-1; e++ {
					for j := 0; j < p; j++ {
						v := big.NewRat(-int64(len(d.Y)), int64(3*d.Classes*d.Classes))
						if c == e {
							v.Add(v, big.NewRat(int64(len(d.Y)), int64(3*d.Classes)))
						}
						J[c*p+j][e*p+j] = v
					}
				}
			}
		}
		trace := []map[string]any{}
		var previous, step []*big.Rat
		target := fixed.ULP(min(plan.Fraction/2, 80+16*refinement))
		if scaleGaussianComplete(d) > 0 {
			target = fixed.ULP(min(plan.Fraction-32, 80+8*refinement))
		}
		first := 0
		if state.Theta != nil {
			theta, J, previous, step, trace = state.Theta, state.J, state.Previous, state.Step, state.Trace
			first = state.Pass
		}
		if state.Final != nil {
			return scaleFinalContinue(t, f, d, &state, theta, statePath, start)
		}
		for pass := first; pass < cap; pass++ {
			var r map[string]any
			var F []*big.Rat
			var evalerr *big.Rat
			if d.Family == "multinomial" && q > 8 && statePath != "" && limit > 0 {
				// Only coefficient indices partition the score. Every entry is
				// still a complete-cohort total at the same public theta.
				if scaleFitBand(d, theta).Cmp(big.NewRat(1, 2)) >= 0 {
					t.Fatal("declared whole-fit predictor band exceeded")
				}
				x := d
				x.Beta, x.ExactBeta = make([]float64, q), theta
				x.ScoreStart, x.ScoreEnd = state.ScoreNext, min(q, state.ScoreNext+min(p, 20))
				r = scaleMultinomial(t, f, x)
				if state.Score == nil {
					state.Score = make([]ScaleTotal, q)
				}
				for j, total := range r["score"].([]ScaleTotal) {
					if total.Value != nil {
						state.Score[j] = total
					}
				}
				state.ScoreNext = x.ScoreEnd
				if state.ScoreNext < q {
					state.Theta, state.J = theta, J
					state.Previous, state.Step, state.Trace = previous, step, trace
					state.Pass, state.Refinement = pass, refinement
					return scaleSaveFit(t, f, &state, statePath, start)
				}
				r["score"] = state.Score
				F, evalerr = srtotals(state.Score)
				for j := range F {
					F[j] = new(big.Rat).Neg(F[j])
				}
				state.Score, state.ScoreNext = nil, 0
			} else {
				r, F, evalerr = scaleFitAt(t, f, d, theta, false)
			}
			if previous != nil {
				den := scaleRat(0)
				for _, v := range step {
					den.Add(den, srmul(v, v))
				}
				js := srmatvec(J, step)
				if den.Sign() > 0 {
					for j := range J {
						diff := srsub(srsub(F[j], previous[j]), js[j])
						for k := range J[j] {
							J[j][k].Add(J[j][k], srdiv(srmul(diff, step[k]), den))
							J[j][k].SetFrac(scaleRound(J[j][k], plan.Fraction), scalePow(plan.Fraction))
						}
					}
				}
			}
			B, err := scaleSolverInverse(J, plan.Fraction+64)
			if err != nil {
				last = err.Error()
				break
			}
			delta := srmatvec(B, F)
			size := srvecnorm(delta)
			trace = append(trace, map[string]any{"pass": pass, "step": srfloat(size), "score_error": srfloat(evalerr), "information": false, "predictor_band": srfloat(scaleFitBand(d, theta))})
			t.Logf("score pass=%d fraction=%d step=%g seconds=%.3f", pass, plan.Fraction, srfloat(size), time.Since(start).Seconds())
			unitCheckpoint(t, f, fmt.Sprintf("score-%d", pass))
			if size.Cmp(target) < 0 || size.Cmp(srmul(scaleRat(4), srmul(srnorm(B), evalerr))) < 0 {
				if statePath != "" && limit > 0 {
					state.Theta = theta
					state.J = J
					state.Previous = previous
					state.Step = step
					state.Trace = trace
					state.Refinement = refinement
					state.Pass = pass
					state.Final = &scaleFinalState{}
					if d.Family == "multinomial" {
						// These enclosures are already at the returned theta. Final
						// information does not require another score evaluation.
						state.Final.Score = r["score"].([]ScaleTotal)
						state.Final.F, state.Final.Error = F, evalerr
					}
					return scaleSaveFit(t, f, &state, statePath, start)
				}
				state.InformationEvaluations++
				r, F, evalerr = scaleFitAt(t, f, d, theta, true)
				var finish map[string]any
				var e error
				if d.Family == "multinomial" {
					d.Beta = make([]float64, q)
					d.ExactBeta = theta
					finish, e = scaleMultiFinish(t, d, r)
				} else {
					finish, e = scaleGEEFinish(t, f, d, theta, r, F, evalerr)
				}
				if e == nil {
					finish["iterations"] = trace
					finish["information_evaluations"] = state.InformationEvaluations
					f.he.Cost = scaleCostAdd(f.he.Cost, state.Cost)
					f.Cuts += state.Cuts
					f.Totals += state.Totals
					finish["share_layer"] = f.Measurement()
					finish["fraction_refinements"] = refinement
					finish["seconds"] = state.Seconds + time.Since(start).Seconds()
					return finish
				}
				last = e.Error()
				t.Log(last)
				break
			}
			factor := scaleRat(1)
			if size.Cmp(big.NewRat(1, 8)) > 0 {
				factor = srdiv(big.NewRat(1, 8), size)
			}
			// Public coefficient damping keeps the declared predictor box.
			for cut := 0; ; cut++ {
				candidate := make([]*big.Rat, q)
				for j := range candidate {
					candidate[j] = srsub(theta[j], srmul(factor, delta[j]))
				}
				if scaleFitBand(d, candidate).Cmp(big.NewRat(499, 1000)) < 0 {
					break
				}
				if cut >= 64 {
					t.Fatal("score step cannot remain in the declared predictor band")
				}
				factor.Quo(factor, scaleRat(2))
			}
			step = make([]*big.Rat, q)
			previous = F
			for j := range delta {
				step[j] = new(big.Rat).Neg(srmul(factor, delta[j]))
				old := theta[j]
				next := sradd(old, step[j])
				next.SetFrac(scaleRound(next, plan.Fraction), scalePow(plan.Fraction))
				step[j] = srsub(next, old)
				theta[j] = next
			}
			if pass+1 >= cap {
				t.Fatal("score-only fit did not converge within public iteration cap")
			}
			if statePath != "" && limit > 0 && pass-first+1 >= limit {
				state.Refinement = refinement
				state.Pass = pass + 1
				state.Theta = theta
				state.J = J
				state.Previous = previous
				state.Step = step
				state.Trace = trace
				return scaleSaveFit(t, f, &state, statePath, start)
			}
		}
		state.Theta = nil
		state.Pass = 0
		state.Cost = scaleCostAdd(state.Cost, f.he.Cost)
		state.Cuts += f.Cuts
		state.Totals += f.Totals
	}
	t.Fatalf("whole fit refused: %s", last)
	return nil
}

func scaleFitBand(d scaleData, theta []*big.Rat) *big.Rat {
	p := len(d.ColumnOwners)
	blocks := 1
	if d.Family == "multinomial" {
		blocks = d.Classes - 1
	}
	band := scaleRat(0)
	for c := 0; c < blocks; c++ {
		v := scaleRat(0)
		for _, b := range theta[c*p : (c+1)*p] {
			v.Add(v, srabs(b))
		}
		band = srmax(band, v)
	}
	return band
}

func scaleFitAt(t *testing.T, f *ScaleFixture, d scaleData, theta []*big.Rat, final bool) (map[string]any, []*big.Rat, *big.Rat) {
	if scaleFitBand(d, theta).Cmp(big.NewRat(1, 2)) >= 0 {
		t.Fatal("declared whole-fit predictor band exceeded")
	}
	d.Final = final
	p := len(d.ColumnOwners)
	if d.Family == "multinomial" {
		d.Beta = make([]float64, len(theta))
		d.ExactBeta = theta
		r := scaleMultinomial(t, f, d)
		F, e := srtotals(r["score"].([]ScaleTotal))
		for j := range F {
			F[j] = new(big.Rat).Neg(F[j])
		}
		return r, F, e
	}
	d.Beta = make([]float64, p)
	d.ExactBeta = theta[:p]
	d.Alpha = make([]float64, len(theta)-p-1)
	d.ExactAlpha = theta[p+1:]
	r := scaleGEE(t, f, d)
	if r["route"] != "share" {
		t.Fatal("whole fit retains engine route")
	}
	F, e := srtotals(r["score"].([]ScaleTotal))
	for j := range F {
		F[j] = new(big.Rat).Neg(F[j])
	}
	square, count := r["pearson_square"].(ScaleTotal), r["count"].(ScaleTotal)
	F = append(F, srsub(srmul(theta[p], count.Value), square.Value))
	e = srmax(e, sradd(srmul(srabs(theta[p]), count.Error), square.Error))
	if d.Correlation == "exchangeable" {
		Q, N := r["cluster_square"].(ScaleTotal), r["pair_count_twice"].(ScaleTotal)
		F = append(F, srsub(srmul(srmul(theta[p], theta[p+1]), N.Value), srsub(Q.Value, square.Value)))
		e = srmax(e, sradd(srmul(srabs(srmul(theta[p], theta[p+1])), N.Error), sradd(Q.Error, square.Error)))
	} else if d.Correlation == "ar1" || d.Correlation == "unstructured" {
		pairs := r["correlation_pairs"].([]map[string]any)
		if d.Correlation == "ar1" {
			F = append(F, scaleRat(0))
		}
		for j, pair := range pairs {
			product := pair["total"].(ScaleTotal)
			count := scaleRat(int64(pair["count"].(int)))
			a := theta[p+1]
			rho, der := new(big.Rat).Set(a), scaleRat(1)
			if d.Correlation == "ar1" {
				lag := pair["lag"].(int)
				rho = scaleRat(1)
				for l := 0; l < lag; l++ {
					rho.Mul(rho, a)
				}
				der = scaleRat(int64(lag))
				for l := 1; l < lag; l++ {
					der.Mul(der, a)
				}
			} else {
				a = theta[p+1+j]
				rho = a
			}
			v := srmul(der, srsub(srmul(srmul(theta[p], rho), count), product.Value))
			if d.Correlation == "ar1" {
				F[p+1].Add(F[p+1], v)
				e.Add(e, srmul(srabs(der), product.Error))
			} else {
				F = append(F, v)
				e = srmax(e, product.Error)
			}
		}
	}
	return r, F, e
}

func scaleGEEFinish(t *testing.T, f *ScaleFixture, d scaleData, theta []*big.Rat, r map[string]any, F []*big.Rat, fe *big.Rat, prepared ...*scaleFinalState) (map[string]any, error) {
	n, p, q := len(d.Y), len(d.ColumnOwners), len(theta)
	T := 0
	for _, w := range d.Wave {
		T = max(T, w+1)
	}
	// The Step L whole-ball differential envelope, on its unchanged domain.
	betaNorm := scaleRat(0)
	for _, b := range theta[:p] {
		betaNorm.Add(betaNorm, srabs(b))
	}
	if betaNorm.Cmp(big.NewRat(1, 2)) >= 0 || theta[p].Cmp(big.NewRat(1, 4)) <= 0 || theta[p].Cmp(scaleRat(4)) >= 0 {
		return nil, fmt.Errorf("GEE certificate parameter band")
	}
	for _, a := range theta[p+1:] {
		if srabs(a).Cmp(big.NewRat(1, 2)) >= 0 {
			return nil, fmt.Errorf("GEE correlation certificate band")
		}
	}
	for _, y := range d.Y {
		if math.Abs(y) > 2 {
			return nil, fmt.Errorf("GEE certificate response band")
		}
	}
	// Gershgorin is a conservative sufficient point check of R >= I/4.
	if d.Correlation != "independence" {
		row := scaleRat(0)
		if d.Correlation == "exchangeable" {
			row = srmul(scaleRat(int64(T-1)), srabs(theta[p+1]))
		} else if d.Correlation == "ar1" {
			v := scaleRat(1)
			for l := 1; l < T; l++ {
				v.Mul(v, srabs(theta[p+1]))
				row.Add(row, srmul(scaleRat(2), v))
			}
		} else {
			for _, a := range theta[p+1:] {
				row.Add(row, srabs(a))
			}
		}
		if row.Cmp(big.NewRat(3, 4)) >= 0 {
			return nil, fmt.Errorf("GEE correlation spectral enclosure")
		}
	}
	LJ := srmul(scaleRat(int64(n*q*q)), new(big.Rat).SetInt(new(big.Int).Lsh(new(big.Int).Exp(big.NewInt(int64(T)), big.NewInt(6), nil), 25)))
	LS := srmul(scaleRat(int64(n*q)), new(big.Rat).SetInt(new(big.Int).Lsh(new(big.Int).Exp(big.NewInt(int64(T)), big.NewInt(8), nil), 21)))
	h := fixed.ULP(uint(LJ.Num().BitLen() + 32))
	J := make(fixed.Matrix, q)
	for i := range J {
		J[i] = make([]*big.Rat, q)
	}
	je := scaleRat(0)
	// Forward differences are enclosed by the analytic second-derivative bound,
	// not a sampled-derivative claim. These are score probes, no information.
	if len(prepared) > 0 {
		J, je = prepared[0].J, prepared[0].JE
	} else if scaleGaussianComplete(d) > 0 {
		J, je, _ = scaleGaussianJacobian(t, f, d, theta, r["score"].([]ScaleTotal), r["bread"].([][]ScaleTotal))
	} else {
		for j := 0; j < q; j++ {
			x := append([]*big.Rat{}, theta...)
			x[j] = sradd(x[j], h)
			_, v, e := scaleFitAt(t, f, d, x, false)
			for i := range J {
				J[i][j] = srdiv(srsub(v[i], F[i]), h)
			}
			je.Add(je, sradd(srdiv(sradd(fe, e), h), srmul(LJ, h)))
			unitCheckpoint(t, f, fmt.Sprintf("certificate-probe-%d", j))
		}
	}

	B, e := srinverse(J)
	if e != nil {
		return nil, e
	}
	bn := srnorm(B)
	eta := sradd(srvecnorm(srmatvec(B, F)), srmul(bn, fe))
	radius := srmax(srmul(scaleRat(4), eta), fixed.ULP(120))
	contraction := srmul(bn, sradd(je, srmul(LJ, radius)))
	if contraction.Cmp(big.NewRat(1, 2)) >= 0 {
		return nil, fmt.Errorf("GEE root contraction")
	}
	distance := srdiv(eta, srsub(scaleRat(1), contraction))
	if distance.Cmp(radius) > 0 {
		return nil, fmt.Errorf("GEE root ball")
	}
	if sradd(betaNorm, srmul(scaleRat(int64(q)), radius)).Cmp(big.NewRat(1, 2)) >= 0 || srsub(theta[p], radius).Cmp(big.NewRat(1, 4)) <= 0 || sradd(theta[p], radius).Cmp(scaleRat(4)) >= 0 || srmul(scaleRat(int64(8*T*q)), radius).Cmp(big.NewRat(1, 8)) >= 0 {
		return nil, fmt.Errorf("GEE root leaves parameter band")
	}
	for _, a := range theta[p+1:] {
		if sradd(srabs(a), radius).Cmp(big.NewRat(1, 2)) >= 0 {
			return nil, fmt.Errorf("GEE root leaves correlation band")
		}
	}
	bread, be := srmatrix(r["bread"].([][]ScaleTotal))
	meat, me := srmatrix(r["meat"].([][]ScaleTotal))
	be.Add(be, srmul(scaleRat(int64(p)), srmul(LS, distance)))
	me.Add(me, srmul(scaleRat(int64(p)), srmul(LS, distance)))
	inv, e := srinverse(bread)
	if e != nil {
		return nil, e
	}
	b := srnorm(inv)
	pert := srmul(b, be)
	if pert.Cmp(scaleRat(1)) >= 0 {
		return nil, fmt.Errorf("GEE sandwich conditioning")
	}
	db := srdiv(srmul(b, pert), srsub(scaleRat(1), pert))
	cov := srproduct(inv, srproduct(meat, inv))
	ce := sradd(srmul(sradd(srmul(scaleRat(2), srmul(b, db)), srmul(db, db)), srnorm(meat)), srmul(srmul(sradd(b, db), sradd(b, db)), me))
	beta, se, alpha := make([]float64, p), make([]float64, p), make([]float64, q-p-1)
	coeferr, see := new(big.Rat).Set(distance), scaleRat(0)
	for j, x := range theta {
		v := srfloat(x)
		coeferr = srmax(coeferr, sradd(distance, srabs(srsub(x, new(big.Rat).SetFloat64(v)))))
		if j < p {
			beta[j] = v
		} else if j > p {
			alpha[j-p-1] = v
		}
	}
	for j := range se {
		if srsub(cov[j][j], ce).Sign() <= 0 {
			return nil, fmt.Errorf("GEE sandwich variance enclosure")
		}
		se[j] = math.Sqrt(srfloat(cov[j][j]))
		z := new(big.Rat).SetFloat64(se[j])
		see = srmax(see, srdiv(sradd(ce, srabs(srsub(srmul(z, z), cov[j][j]))), z))
	}
	components := map[string]fixed.ErrorComponent{}
	for _, name := range []string{"input-quantization", "local-factor-evaluation", "chain-reduction", "mpc-arithmetic", "approximation", "release-conversion"} {
		components[name] = fixed.ErrorComponent{Coefficient: scaleRat(0), StandardError: scaleRat(0), Objective: scaleRat(0)}
	}
	components["solver-conditioning"] = fixed.ErrorComponent{Coefficient: coeferr, StandardError: see, Objective: scaleRat(0)}
	cert, e := fixed.Assemble(components, scaleRat(0))
	if e != nil {
		return nil, e
	}
	if !cert.Pass {
		return nil, fmt.Errorf("GEE whole certificate needs refinement: %g %g", srfloat(coeferr), srfloat(see))
	}
	return map[string]any{"coefficients": beta, "se": se, "alpha": alpha, "scale": srfloat(theta[p]), "certificate": cert, "root_certificate": map[string]any{"radius": radius, "distance": distance, "contraction": contraction, "jacobian_error": je, "differential_bound": LJ, "sandwich_differential_bound": LS}, "whole_fit_certificate": true, "guard_integrated": false, "production_release": false, "objective_defined": false}, nil
}

// Save no ScaleValue, ciphertext, key, mask or owner share.
func scaleSaveFit(t *testing.T, f *ScaleFixture, state *scaleFitState, path string, start time.Time) map[string]any {
	state.Cost = scaleCostAdd(state.Cost, f.he.Cost)
	state.Cuts += f.Cuts
	state.Totals += f.Totals
	state.Seconds += time.Since(start).Seconds()
	raw, e := json.MarshalIndent(state, "", "  ")
	fixtureRequire(t, e)
	fixtureRequire(t, os.WriteFile(path+".tmp", raw, 0600))
	fixtureRequire(t, os.Rename(path+".tmp", path))
	return map[string]any{"status": "continuation", "completed": false, "whole_fit_certificate": false, "production_release": false, "passes": state.Pass, "cost": state.Cost, "final_phase": state.Final != nil}
}
func scaleMergeTotals(dst, src [][]ScaleTotal) [][]ScaleTotal {
	if dst == nil {
		dst = make([][]ScaleTotal, len(src))
		for j := range dst {
			dst[j] = make([]ScaleTotal, len(src[j]))
		}
	}
	for j, row := range src {
		for k, v := range row {
			if v.Value != nil {
				dst[j][k] = v
			}
		}
	}
	return dst
}
func scaleFinalContinue(t *testing.T, f *ScaleFixture, d scaleData, state *scaleFitState, theta []*big.Rat, path string, start time.Time) map[string]any {
	a := state.Final
	p := len(d.ColumnOwners)
	q := len(theta)
	rows := p
	if d.Family == "multinomial" {
		rows = q
	}
	// Public dimensions select bounded work; no private schedule or tuning knob.
	batch := rows
	if rows > 8 {
		batch = 4
	}
	if len(d.Y) > 10000 {
		batch = 1
	}
	splitGaussian := scaleGaussianComplete(d) > 0
	if splitGaussian && a.BreadRow < rows {
		d.FinalRowStart = a.BreadRow
		d.FinalRowEnd = min(rows, a.BreadRow+batch)
		d.SkipFinalMeat = true
		r, F, e := scaleFitAt(t, f, d, theta, true)
		a.Score, a.F, a.Error = r["score"].([]ScaleTotal), F, e
		a.Bread = scaleMergeTotals(a.Bread, r["bread"].([][]ScaleTotal))
		a.BreadRow = d.FinalRowEnd
		a.Chunks++
		return scaleSaveFit(t, f, state, path, start)
	}
	if a.Row < rows {
		d.FinalRowStart = a.Row
		d.FinalRowEnd = min(rows, a.Row+batch)
		splitMulti := d.Family == "multinomial" && q > 8
		if splitMulti {
			c := a.Row / p
			d.FinalRowEnd = min(d.FinalRowEnd, (c+1)*p)
			d.FinalClassStart = max(c, a.Class)
			d.FinalClassEnd = d.FinalClassStart + 1
			d.SkipLoglik = true
		}
		d.SkipFinalBread = splitGaussian
		d.SkipFinalScore = d.Family == "multinomial" && a.Score != nil
		r, F, e := scaleFitAt(t, f, d, theta, true)
		if len(F) > 0 {
			a.Score = r["score"].([]ScaleTotal)
			a.F = F
			a.Error = e
		}
		if d.Family == "multinomial" {
			a.Information = scaleMergeTotals(a.Information, r["information"].([][]ScaleTotal))
			if v, ok := r["loglik"]; ok {
				a.Loglik = v.(ScaleTotal)
			}
		} else {
			a.Bread = scaleMergeTotals(a.Bread, r["bread"].([][]ScaleTotal))
			a.Meat = scaleMergeTotals(a.Meat, r["meat"].([][]ScaleTotal))
		}
		if splitMulti && d.FinalClassEnd < d.Classes-1 {
			a.Class = d.FinalClassEnd
		} else {
			a.Row = d.FinalRowEnd
			a.Class = 0
		}
		a.Chunks++
		if splitMulti || a.Row < rows || d.Family != "multinomial" {
			return scaleSaveFit(t, f, state, path, start)
		}
	}
	if d.Family == "multinomial" && a.Loglik.Value == nil {
		d.Beta, d.ExactBeta = make([]float64, q), theta
		d.Final, d.LoglikOnly = true, true
		r := scaleMultinomial(t, f, d)
		a.Loglik = r["loglik"].(ScaleTotal)
	}
	if scaleGaussianComplete(d) > 0 && a.J == nil {
		a.J, a.JE, a.Probe = scaleGaussianJacobian(t, f, d, theta, a.Score, a.Bread)
	}
	if d.Family != "multinomial" && scaleGaussianComplete(d) == 0 && a.Probe < q {
		T := 0
		for _, w := range d.Wave {
			T = max(T, w+1)
		}
		L := srmul(scaleRat(int64(len(d.Y)*q*q)), new(big.Rat).SetInt(new(big.Int).Lsh(new(big.Int).Exp(big.NewInt(int64(T)), big.NewInt(6), nil), 25)))
		h := fixed.ULP(uint(L.Num().BitLen() + 32))
		if a.J == nil {
			a.J = make(fixed.Matrix, q)
			for i := range a.J {
				a.J[i] = make([]*big.Rat, q)
			}
			a.JE = scaleRat(0)
		}
		x := append([]*big.Rat{}, theta...)
		x[a.Probe] = sradd(x[a.Probe], h)
		_, v, e := scaleFitAt(t, f, d, x, false)
		for i := range a.J {
			a.J[i][a.Probe] = srdiv(srsub(v[i], a.F[i]), h)
		}
		a.JE.Add(a.JE, sradd(srdiv(sradd(a.Error, e), h), srmul(L, h)))
		a.Probe++
		if a.Probe < q {
			return scaleSaveFit(t, f, state, path, start)
		}
	}
	r := map[string]any{"score": a.Score, "information": a.Information, "bread": a.Bread, "meat": a.Meat, "loglik": a.Loglik}
	var finish map[string]any
	var err error
	if d.Family == "multinomial" {
		d.Beta = make([]float64, q)
		d.ExactBeta = theta
		finish, err = scaleMultiFinish(t, d, r)
	} else {
		finish, err = scaleGEEFinish(t, f, d, theta, r, a.F, a.Error, a)
	}
	if err != nil {
		if state.Refinement >= 2 {
			t.Fatal("continued final certificate refused:", err)
		}
		t.Log("refining final precision:", err)
		state.InformationEvaluations++
		state.Refinement++
		state.Final = nil
		state.Theta = nil
		state.Pass = 0
		state.J = nil
		state.Previous = nil
		state.Step = nil
		state.Trace = nil
		return scaleSaveFit(t, f, state, path, start)
	}
	f.he.Cost = scaleCostAdd(f.he.Cost, state.Cost)
	f.Cuts += state.Cuts
	f.Totals += state.Totals
	finish["iterations"] = state.Trace
	finish["information_evaluations"] = 1 + state.InformationEvaluations
	finish["information_chunks"] = a.Chunks
	finish["certificate_score_probes"] = a.Probe
	finish["share_layer"] = f.Measurement()
	finish["fraction_refinements"] = state.Refinement
	finish["seconds"] = state.Seconds + time.Since(start).Seconds()
	return finish
}

func TestScaleFitFile(t *testing.T) {
	path := os.Getenv("DSVERT_SCALE_FIT_INPUT")
	if path == "" {
		t.Skip("explicit synthetic whole-fit fixture")
	}
	raw, e := os.ReadFile(path)
	fixtureRequire(t, e)
	var d scaleData
	fixtureRequire(t, json.Unmarshal(raw, &d))
	unitStart(t)
	r := scaleFit(t, d)
	r["live_session"] = unitLive()
	r["live_checkpoints"] = unitSession.sequence
	raw, e = json.MarshalIndent(r, "", "  ")
	fixtureRequire(t, e)
	fixtureRequire(t, os.WriteFile(os.Getenv("DSVERT_SCALE_FIT_OUTPUT"), raw, 0600))
}
