//go:build dsvert_p5_test

package cross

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

type coxState struct {
	Comparisons, Decisions    uint64
	Input, Binary             string
	Beta, Previous, Step      []*big.Rat
	J                         fixed.Matrix
	Pass                      int
	Final                     bool
	FinalValue                *coxEvaluation
	FinalRow, FinalChunks     int
	Refinement                uint
	Trace                     []map[string]any
	Cost                      GuardCost
	Cuts, Totals, Routes, OTs uint64
	Seconds                   float64
}

func coxFinish(d coxData, beta []*big.Rat, v coxEvaluation) (map[string]any, error) {
	score, se := srtotals(v.Score)
	I, ie := srmatrix(v.Information)
	B, err := srinverse(I)
	if err != nil {
		return nil, err
	}
	eta := sradd(srvecnorm(srmatvec(B, score)), srmul(srnorm(B), se))
	radius := srmax(srmul(scaleRat(4), eta), fixed.ULP(100))
	xb := scaleRat(1)
	if d.Ties == "exact" {
		xb = scaleRat(int64(d.Cap))
	}
	cert, err := fixed.BreslowCertificate(I, B, score, ie, se, v.Loglik.Error, xb, scaleRat(int64(d.Events)), radius)
	if err != nil {
		return nil, err
	}
	ce, see, oe := new(big.Rat).Set(cert.Root.Coefficient), new(big.Rat).Set(cert.Root.StandardError), new(big.Rat).Set(cert.Objective)
	coefficients, stderr := make([]float64, len(beta)), make([]float64, len(beta))
	for j, b := range beta {
		coefficients[j] = srfloat(b)
		ce = srmax(ce, sradd(cert.Root.Coefficient, srabs(srsub(b, new(big.Rat).SetFloat64(coefficients[j])))))
		if B[j][j].Sign() <= 0 {
			return nil, fmt.Errorf("nonpositive Cox covariance")
		}
		stderr[j] = math.Sqrt(srfloat(B[j][j]))
		z := new(big.Rat).SetFloat64(stderr[j])
		see = srmax(see, sradd(cert.Root.StandardError, srdiv(srabs(srsub(srmul(z, z), B[j][j])), z)))
	}
	objective := srfloat(v.Loglik.Value)
	oe.Add(oe, srabs(srsub(v.Loglik.Value, new(big.Rat).SetFloat64(objective))))
	components := map[string]fixed.ErrorComponent{}
	for _, name := range []string{"input-quantization", "local-factor-evaluation", "chain-reduction", "mpc-arithmetic", "approximation", "release-conversion"} {
		components[name] = fixed.ErrorComponent{Coefficient: scaleRat(0), StandardError: scaleRat(0), Objective: scaleRat(0)}
	}
	components["solver-conditioning"] = fixed.ErrorComponent{Coefficient: ce, StandardError: see, Objective: oe}
	assembled, err := fixed.Assemble(components, srabs(v.Loglik.Value))
	if err != nil {
		return nil, err
	}
	// The general package contract permits relative objective error. This
	// Cox request also requires an absolute 1e-8 likelihood enclosure.
	if !assembled.Pass || oe.Cmp(big.NewRat(1, 100000000)) >= 0 {
		return nil, fmt.Errorf("Cox whole certificate needs refinement: %g %g %g", srfloat(ce), srfloat(see), srfloat(oe))
	}
	band := scaleRat(0)
	for _, b := range beta {
		band.Add(band, srabs(b))
	}
	band.Add(band, srmul(scaleRat(int64(len(beta))), ce))
	if band.Cmp(big.NewRat(1, 2)) >= 0 {
		return nil, fmt.Errorf("final coefficient enclosure leaves guard band")
	}
	return map[string]any{"coefficients": coefficients, "se": stderr, "loglik": objective, "certificate": assembled, "root_certificate": cert, "whole_fit_certificate": true, "guard_integrated": false, "production_release": false, "final_band": srfloat(band), "information_evaluations": 1}, nil
}

func coxFit(t *testing.T, d coxData) map[string]any {
	start := time.Now()
	route := d.route()
	if route != "share" {
		return map[string]any{"route": route, "completed": false, "production_release": false}
	}
	if d.Events < 5 {
		t.Fatal("Cox event count below nfilter.tab")
	}
	if d.Ties == "exact" && !coxGap(d) {
		for _, s := range coxMakeLayout(d).slots {
			if s.count > d.Cap {
				return map[string]any{"route": "engine: exact tie above public cap", "completed": false, "production_release": false}
			}
		}
	}
	raw, e := json.Marshal(d)
	fixtureRequire(t, e)
	input := fmt.Sprintf("%x", sha256.Sum256(raw))
	path, e := os.Executable()
	fixtureRequire(t, e)
	raw, e = os.ReadFile(path)
	fixtureRequire(t, e)
	binary := fmt.Sprintf("%x", sha256.Sum256(raw))
	state := coxState{Input: input, Binary: binary}
	statePath := os.Getenv("DSVERT_COX_STATE")
	if unitLive() {
		statePath = ""
	}
	if statePath != "" {
		raw, e = os.ReadFile(statePath)
		if e == nil {
			fixtureRequire(t, json.Unmarshal(raw, &state))
			if state.Input != input || state.Binary != binary {
				t.Fatal("Cox continuation identity changed")
			}
		} else if !os.IsNotExist(e) {
			t.Fatal(e)
		}
	}
	limit, _ := strconv.Atoi(os.Getenv("DSVERT_COX_PASSES"))
	if unitLive() {
		limit = 0
	}
	p, n := len(d.ColumnOwners), len(d.X)
	// The 48-bit seed plus two scan allowances required one refinement in
	// the measured whole fit. Start one step higher to avoid repeated final
	// information. The complete certificate still decides acceptance.
	fraction := uint(80+2*bits.Len(uint(n))) + 32*state.Refinement
	mag := uint(64 + 2*bits.Len(uint(n)))
	if d.Ties == "exact" {
		fraction += uint(64 + 2*d.Cap*bits.Len(uint(n)))
		mag += uint(4 * d.Cap * bits.Len(uint(n)))
	}
	if coxGap(d) {
		fraction += 32
		mag += uint(8 * bits.Len(uint(n)))
	}
	f := NewScaleFixture(t, ScalePlan{d.Owners, fraction, mag, uint64(n) * uint64(10000000+10000*p*p)}, max(2, (n+8191)/8192), 1)
	if n >= scaleLocalPoolThreshold {
		// Leave room for continuous local columns and risk-set scan shares.
		f.cacheBudget = scaleCacheLimit / 2
		f.factorColumns = 4
	}
	r := &coxRouter{f: f}
	if coxGap(d) {
		r.gap = coxNewGapPlan(t, r, d)
		if !r.gap.capPass {
			return map[string]any{"route": "engine: tie above public cap", "completed": false, "production_release": false}
		}
	}
	save := func() map[string]any {
		state.Cost = scaleCostAdd(state.Cost, f.he.Cost)
		state.Cuts += f.Cuts
		state.Totals += f.Totals
		state.Routes += r.routes
		state.OTs += r.ots
		state.Comparisons += r.comparisons
		state.Decisions += r.decisions
		state.Seconds += time.Since(start).Seconds()
		raw, e := json.Marshal(state)
		fixtureRequire(t, e)
		if statePath == "" {
			t.Fatal("continuation path required")
		}
		fixtureRequire(t, os.WriteFile(statePath+".tmp", raw, 0600))
		fixtureRequire(t, os.Rename(statePath+".tmp", statePath))
		return map[string]any{"completed": false, "continuation": true, "passes": state.Pass, "cost": state.Cost, "production_release": false}
	}
	if state.Beta == nil {
		state.Beta = make([]*big.Rat, p)
		state.J = make(fixed.Matrix, p)
		for j := 0; j < p; j++ {
			state.Beta[j] = scaleRat(0)
			state.J[j] = make([]*big.Rat, p)
			for k := 0; k < p; k++ {
				state.J[j][k] = scaleRat(0)
			}
			state.J[j][j] = big.NewRat(-int64(d.Events), 3)
		}
	}
	first := state.Pass
	for state.Pass < 80 {
		if state.Final {
			rows := p
			if limit > 0 {
				rows = 4
			}
			if s := os.Getenv("DSVERT_COX_FINAL_ROWS"); s != "" && !unitLive() {
				rows, e = strconv.Atoi(s)
				fixtureRequire(t, e)
				if rows < 1 {
					t.Fatal("Cox final row budget")
				}
			}
			r.first, r.last = state.FinalRow, min(p, state.FinalRow+rows)
			r.skipScore, r.skipLog = true, state.FinalRow > 0
			r.center = state.FinalValue.Score
			v := coxEvaluate(t, r, d, state.Beta, true)
			if state.FinalValue.Information == nil {
				state.FinalValue.Information = make([][]ScaleTotal, p)
				for j := 0; j < p; j++ {
					state.FinalValue.Information[j] = make([]ScaleTotal, p)
				}
			}
			for j, row := range v.Information {
				for k, value := range row {
					if value.Value != nil {
						state.FinalValue.Information[j][k] = value
					}
				}
			}
			if v.Loglik.Value != nil {
				state.FinalValue.Loglik = v.Loglik
			}
			state.FinalRow = r.last
			state.FinalChunks++
			if state.FinalRow < p {
				return save()
			}
			for j := 0; j < p; j++ {
				for k := 0; k < j; k++ {
					if d.Ties == "exact" {
						a, b := state.FinalValue.Information[j][k], state.FinalValue.Information[k][j]
						state.FinalValue.Information[j][k] = ScaleTotal{srdiv(sradd(a.Value, b.Value), scaleRat(2)), srdiv(sradd(a.Error, b.Error), scaleRat(2))}
					}
					state.FinalValue.Information[k][j] = state.FinalValue.Information[j][k]
				}
			}
			result, err := coxFinish(d, state.Beta, *state.FinalValue)
			if err != nil {
				if state.Refinement >= 2 {
					t.Fatal(err)
				}
				t.Log(err)
				state.Refinement++
				state.Final = false
				state.FinalValue = nil
				state.FinalRow = 0
				state.Previous = nil
				state.Step = nil
				return save()
			}
			f.he.Cost = scaleCostAdd(state.Cost, f.he.Cost)
			f.Cuts += state.Cuts
			f.Totals += state.Totals
			result["share_layer"] = f.Measurement()
			result["iterations"] = state.Trace
			result["seconds"] = state.Seconds + time.Since(start).Seconds()
			result["routes"] = state.Routes + r.routes
			result["routing_ots"] = state.OTs + r.ots
			result["sort_comparison_bits"] = state.Comparisons + r.comparisons
			result["aggregate_decision_bits"] = state.Decisions + r.decisions
			result["completed"] = true
			result["route"] = "share"
			result["owners"] = d.Owners
			result["n"] = n
			result["p"] = p
			result["events"] = d.Events
			result["ties"] = d.Ties
			result["final_chunks"] = state.FinalChunks
			result["information_evaluations"] = int(state.Refinement) + 1
			result["precision_refinements"] = state.Refinement
			return result
		}
		v := coxEvaluate(t, r, d, state.Beta, false)
		score, evalerr := srtotals(v.Score)
		if state.Previous != nil {
			den := scaleRat(0)
			for _, v := range state.Step {
				den.Add(den, srmul(v, v))
			}
			js := srmatvec(state.J, state.Step)
			if den.Sign() > 0 {
				for j := range state.J {
					diff := srsub(srsub(score[j], state.Previous[j]), js[j])
					for k := range state.J[j] {
						state.J[j][k].Add(state.J[j][k], srdiv(srmul(diff, state.Step[k]), den))
						state.J[j][k].SetFrac(scaleRound(state.J[j][k], fraction), scalePow(fraction))
					}
				}
			}
		}
		B, err := scaleSolverInverse(state.J, fraction+64)
		fixtureRequire(t, err)
		step := srmatvec(B, score)
		size := srvecnorm(step)
		state.Trace = append(state.Trace, map[string]any{"pass": state.Pass, "step": srfloat(size), "score_error": srfloat(evalerr)})
		t.Logf("Cox pass=%d step=%g seconds=%.3f", state.Pass, srfloat(size), time.Since(start).Seconds())
		unitCheckpoint(t, f, fmt.Sprintf("score-%d", state.Pass))
		state.Pass++
		// The whole-ball covariance envelope grows with dimension. A stricter
		// public candidate threshold avoids repeating the final p-by-p pass
		// merely to reduce optimizer residual; the certificate remains decisive.
		stopBits := uint(40+3*bits.Len(uint(p))) + 16*state.Refinement
		if d.Ties == "exact" {
			stopBits += uint(3 * bits.Len(uint(d.Cap)))
		}
		if size.Cmp(fixed.ULP(stopBits)) < 0 || size.Cmp(srmul(scaleRat(8), srmul(srnorm(B), evalerr))) < 0 {
			state.Final = true
			state.FinalValue = &coxEvaluation{Score: v.Score}
			if limit > 0 {
				return save()
			}
			continue
		}
		// Public damping, keeping the declared predictor band. No objective opens.
		norm := scaleRat(0)
		for _, s := range step {
			norm.Add(norm, srabs(s))
		}
		damping := scaleRat(1)
		if norm.Cmp(big.NewRat(1, 8)) > 0 {
			damping = srdiv(big.NewRat(1, 8), norm)
		}
		state.Step = make([]*big.Rat, p)
		for j := range step {
			state.Step[j] = new(big.Rat).Neg(srmul(step[j], damping))
			state.Step[j].SetFrac(scaleRound(state.Step[j], fraction), scalePow(fraction))
			state.Beta[j].Add(state.Beta[j], state.Step[j])
		}
		state.Previous = score
		if limit > 0 && state.Pass-first >= limit {
			return save()
		}
	}
	t.Fatal("Cox iteration cap")
	return nil
}
