//go:build dsvert_p5_test

package mpc

// Arbitrary numeric covariates at several owners, protected risk-set moments.
// The specification's weighted-row guard runs before every aggregate release.
// This remains a test-only numerical fixture with explicit dealer entry.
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

type generalCoxData struct {
	X                           [][]float64
	Time, Status, Strata, Start []int64
	ColumnOwners                []int
	Owners                      int
	Ties                        string
}

func generalCox(t *testing.T, d generalCoxData) map[string]any {
	start := time.Now()
	n, p := len(d.X), len(d.ColumnOwners)
	if n < 1 || p < 1 || len(d.Time) != n || len(d.Status) != n || len(d.Strata) != n || d.Owners < 2 || d.Owners > 3 || (d.Ties != "breslow" && d.Ties != "efron") {
		t.Fatal("general Cox shape")
	}
	if len(d.Start) == 0 {
		d.Start = make([]int64, n)
		for i := range d.Start {
			d.Start[i] = math.MinInt64
		}
	}
	if len(d.Start) != n {
		t.Fatal("general Cox entry shape")
	}
	for _, o := range d.ColumnOwners {
		if o < 0 || o >= d.Owners {
			t.Fatal("general Cox column owner")
		}
	}
	events := []coxEvent{}
	seen := map[[2]int64]bool{}
	for i, row := range d.X {
		if len(row) != p || d.Status[i] < 0 || d.Status[i] > 1 || d.Start[i] >= d.Time[i] {
			t.Fatal("general Cox row")
		}
		for _, x := range row {
			z := new(big.Rat).SetFloat64(x)
			if z == nil || new(big.Rat).Abs(z).Cmp(big.NewRat(1, 1)) > 0 {
				t.Fatal("general Cox covariate domain")
			}
		}
		key := [2]int64{d.Strata[i], d.Time[i]}
		if d.Status[i] == 1 && !seen[key] {
			events = append(events, coxEvent{time: key[1], stratum: key[0]})
			seen[key] = true
		}
	}
	for e := range events {
		v := &events[e]
		v.weight = make([]int64, n)
		v.divisor = 1
		for i := range d.X {
			if d.Strata[i] == v.stratum && d.Start[i] < v.time && v.time <= d.Time[i] {
				v.weight[i] = 1
			}
			if d.Strata[i] == v.stratum && d.Time[i] == v.time {
				v.deaths += d.Status[i]
			}
		}
	}
	if d.Ties == "efron" {
		expanded := []coxEvent{}
		for _, event := range events {
			for l := int64(0); l < event.deaths; l++ {
				v := event
				v.weight = make([]int64, n)
				v.divisor = event.deaths
				v.deaths = 1
				for i := range d.X {
					v.weight[i] = event.weight[i] * event.deaths
					if d.Strata[i] == v.stratum && d.Time[i] == v.time && d.Status[i] == 1 {
						v.weight[i] -= l
					}
				}
				expanded = append(expanded, v)
			}
		}
		events = expanded
	}
	if len(events) == 0 {
		t.Fatal("general Cox has no events")
	}
	beta := make([]*big.Rat, p)
	for j := range beta {
		beta[j] = new(big.Rat)
	}
	// Uniform risk-set covariance exceeds 3I in this declared synthetic domain.
	// On |eta|<=1/2, each normalized risk weight is at least one third of
	// its zero-predictor weight. The variational covariance identity therefore
	// bounds information below I throughout the domain. No production admission.
	baseInfo := mixedZeros(p, p, 0)
	for _, event := range events {
		total := new(big.Rat)
		mean := make([]*big.Rat, p)
		for j := range mean {
			mean[j] = new(big.Rat)
		}
		for i, row := range d.X {
			w := big.NewRat(event.weight[i], event.divisor)
			total.Add(total, w)
			for j, x := range row {
				mean[j].Add(mean[j], new(big.Rat).Mul(w, new(big.Rat).SetFloat64(x)))
			}
		}
		for j := range mean {
			mean[j].Quo(mean[j], total)
		}
		for i, row := range d.X {
			w := new(big.Rat).Quo(big.NewRat(event.weight[i]*event.deaths, event.divisor), total)
			for j, x := range row {
				for k, y := range row {
					v := new(big.Rat).Mul(w, new(big.Rat).Mul(new(big.Rat).Sub(new(big.Rat).SetFloat64(x), mean[j]), new(big.Rat).Sub(new(big.Rat).SetFloat64(y), mean[k])))
					baseInfo[j][k] = baseInfo[j][k].add(mixedConstant(pqlPoint(v), 0))
				}
			}
		}
	}
	for j := range baseInfo {
		baseInfo[j][j] = baseInfo[j][j].sub(mixedNumber(3, 0))
	}
	mixedInverse(t, baseInfo)
	f := uint(128)
	bound := pow2(f*uint(d.Owners) + 64)
	chain := cross.NewSyntheticShares(t, d.Owners, n, bound)
	width := 1 + p + p*p
	lanes := len(events)*width + p
	metrics := []map[string]any{}
	var fg *numericGraph
	var fo []int
	var fv []*big.Rat
	final := false
	for pass := 0; pass < 16; pass++ {
		norm := new(big.Rat)
		for _, b := range beta {
			norm.Add(norm, new(big.Rat).Abs(b))
		}
		if norm.Cmp(big.NewRat(1, 2)) >= 0 {
			t.Fatal("general Cox predictor band")
		}
		terms := make([][][]*big.Int, n)
		rowFactors := make([][]*big.Int, d.Owners)
		for o := range rowFactors {
			rowFactors[o] = make([]*big.Int, n)
		}
		for i, row := range d.X {
			terms[i] = make([][]*big.Int, d.Owners)
			for o := range terms[i] {
				terms[i][o] = make([]*big.Int, lanes)
				eta := new(big.Rat)
				for j, x := range row {
					if d.ColumnOwners[j] == o {
						eta.Add(eta, new(big.Rat).Mul(beta[j], new(big.Rat).SetFloat64(x)))
					}
				}
				rowFactors[o][i] = generalLocalExp(t, eta, f)
				ex := new(big.Rat).SetFrac(rowFactors[o][i], pow2(f))
				for e, event := range events {
					for c := 0; c < width; c++ {
						v := new(big.Rat).Set(ex)
						if c > 0 {
							j, k := -1, -1
							if c <= p {
								j = c - 1
							} else {
								j = (c - 1 - p) / p
								k = (c - 1 - p) % p
							}
							if d.ColumnOwners[j] == o {
								v.Mul(v, new(big.Rat).SetFloat64(row[j]))
							}
							if k >= 0 && d.ColumnOwners[k] == o {
								v.Mul(v, new(big.Rat).SetFloat64(row[k]))
							}
						}
						if o == d.Owners-1 {
							v.Mul(v, big.NewRat(event.weight[i], event.divisor))
						}
						terms[i][o][e*width+c] = roundRat(v, f)
					}
				}
				for j, x := range row {
					v := big.NewRat(1, 1)
					if d.ColumnOwners[j] == o {
						v.SetFloat64(x)
					}
					if o == d.Owners-1 {
						v.Mul(v, big.NewRat(d.Status[i], 1))
					}
					terms[i][o][len(events)*width+j] = roundRat(v, f)
				}
			}
		}
		shares, alpha := chain.Convert(t, terms)
		raw := chain.DealerTotalsForTest(t, shares, alpha, bound)
		rowShares, rowAlpha := chain.Convert(t, [][][]*big.Int{rowFactors})
		rowRaw := chain.DealerTotalsForTest(t, rowShares, rowAlpha, bound)
		g := &numericGraph{fraction: f}
		a := generalGraph{g, t}
		entries := make([]*big.Int, lanes)
		nodes := make([]int, lanes)
		err := new(big.Rat).Mul(big.NewRat(int64(32*n*d.Owners+1), 1), fixed.ULP(f))
		for i, v := range raw {
			entries[i] = roundRat(new(big.Rat).SetFrac(v, pow2(f*uint(d.Owners))), f)
			lo, hi := big.NewRat(int64(-2*n), 1), big.NewRat(int64(2*n), 1)
			if i < len(events)*width && i%width == 0 {
				lo = big.NewRat(1, 2)
			}
			nodes[i] = pqlGraphInput(g, i, lo, hi, err)
		}
		score := make([]int, p)
		I := a.zeros(p, p)
		ll := a.number(0)
		for j := range score {
			score[j] = nodes[len(events)*width+j]
			if final {
				ll = a.add(ll, a.scale(score[j], beta[j]))
			}
		}
		riskInverse := make([]int, len(events))
		for e, event := range events {
			base := e * width
			inverse := g.inverse(nodes[base], uint(12+new(big.Int).SetInt64(int64(n)).BitLen()))
			riskInverse[e] = inverse
			means := make([]int, p)
			for j := range means {
				means[j] = a.mul(nodes[base+1+j], inverse)
				score[j] = a.sub(score[j], a.scale(means[j], big.NewRat(event.deaths, 1)))
			}
			for j := range I {
				for k := range I[j] {
					v := a.sub(a.mul(nodes[base+1+p+j*p+k], inverse), a.mul(means[j], means[k]))
					I[j][k] = a.add(I[j][k], a.scale(v, big.NewRat(event.deaths, 1)))
				}
			}
			if final { // Generic range-reduced logarithm, not the narrow atanh box.
				wire := Wire{Op: "input", ErrorBound: err.RatString(), Fraction: f, Bound: new(big.Int).Mul(big.NewInt(int64(2*n)), pow2(f)).String(), Minimum: pow2(f - 1).String()}
				logwire := Wire{Op: "log", Fraction: f, Steps: 10, Terms: 64}
				lg, e := transcendentalGraph(wire, logwire, 1<<30)
				if e != nil {
					t.Fatal(e)
				}
				// Compose its immutable graph, replacing only the declared input node.
				shift := len(g.nodes)
				for _, node := range lg.nodes {
					if node.op == "input" {
						node.op = "alias"
						node.a = nodes[base]
					} else {
						if node.op != "constant" {
							node.a += shift
						}
						if node.op == "add" || node.op == "mul" || node.op == "bit" {
							if node.op != "bit" {
								node.b += shift
							}
						}
					}
					g.nodes = append(g.nodes, node)
				}
				ll = a.sub(ll, a.scale(shift+lg.output, big.NewRat(event.deaths, 1)))
			}
		}
		// Specification 37--39: w_i = v_i sum_e d_e mask_ei/R_e,
		// h_i = w_i x_i' I^-1 x_i. Reuse the same local exponentials and
		// outcome-owner masks as the fit; no row weight or inverse is opened.
		M := a.residualInverse(I, big.NewRat(1, 1), big.NewRat(int64(n*p), 1))
		input := func(v *big.Int, lo, hi, error *big.Rat) int {
			k := len(entries)
			entries = append(entries, v)
			return pqlGraphInput(g, k, lo, hi, error)
		}
		h := make([]int, n)
		for i, row := range d.X {
			ex := input(roundRat(new(big.Rat).SetFrac(rowRaw[i], pow2(f*uint(d.Owners))), f), big.NewRat(3, 5), big.NewRat(5, 3), new(big.Rat).Mul(big.NewRat(int64(9*d.Owners+1), 1), fixed.ULP(f)))
			weight := a.number(0)
			for e, event := range events {
				mask := input(roundRat(big.NewRat(event.weight[i], event.divisor), f), big.NewRat(0, 1), big.NewRat(1, 1), fixed.ULP(f))
				weight = a.add(weight, a.scale(a.mul(mask, riskInverse[e]), big.NewRat(event.deaths, 1)))
			}
			weight = a.rangeOf(a.mul(ex, weight), big.NewRat(0, 1), big.NewRat(int64(n), 1))
			x := make([]int, p)
			for j, v := range row {
				x[j] = input(roundRat(new(big.Rat).SetFloat64(v), f), big.NewRat(-1, 1), big.NewRat(1, 1), fixed.ULP(f))
			}
			quad := a.number(0)
			for j := range x {
				for k := 0; k <= j; k++ {
					v := a.mul(M[j][k], a.mul(x[j], x[k]))
					if j != k {
						v = a.scale(v, big.NewRat(2, 1))
					}
					quad = a.add(quad, v)
				}
			}
			h[i] = a.rangeOf(a.mul(weight, quad), big.NewRat(0, 1), big.NewRat(int64(n*p), 1))
		}
		guard := generalGuard{Leverage: h}
		out := append([]int(nil), score...)
		for _, row := range I {
			out = append(out, row...)
		}
		out = append(out, ll)
		t.Logf("general Cox owners=%d pass=%d events=%d nodes=%d", d.Owners, pass, len(events), len(g.nodes))
		v, m := generalRun(t, g, entries, out, d.Owners, guard)
		metrics = append(metrics, m)
		if v == nil {
			return map[string]any{"family": "cox-general", "n": n, "p": p, "owners": d.Owners, "admitted": false, "guard_integrated": true, "production_release": false, "whole_fit_certificate": false, "iterations": metrics, "chain": chain.Measurement()}
		}
		info := make(fixed.Matrix, p)
		for j := range info {
			info[j] = v[p+j*p : p+(j+1)*p]
		}
		inv := multiInverse(info)
		step := make([]*big.Rat, p)
		size := 0.0
		for j := range step {
			step[j] = new(big.Rat)
			for k := range step {
				step[j].Add(step[j], new(big.Rat).Mul(inv[j][k], v[k]))
			}
			size = math.Max(size, math.Abs(toFloat(step[j])))
		}
		if final {
			fg, fo, fv = g, out, v
			break
		}
		if size < 1e-17 {
			final = true
			continue
		}
		for j := range beta {
			beta[j].Add(beta[j], step[j])
			beta[j].SetFrac(roundRat(beta[j], 160), pow2(160))
		}
	}
	if fg == nil {
		t.Fatal("general Cox optimizer exhausted")
	}
	result := generalLikelihoodResult(t, beta, fg, fo, fv, n)
	for k, v := range map[string]any{"family": "cox-general", "n": n, "p": p, "owners": d.Owners, "ties": d.Ties, "admitted": true, "guard_integrated": true, "guard_k": 5, "guard_tau": "1/2", "M_released": false, "guard_method": "top four weighted-row leverages, certified upwards, every pass", "scope": "test-only numerical fit with the specified weighted-row guard; production admission pending", "chain": chain.Measurement(), "iterations": metrics, "test_dealer_entry": true, "preprocessing": "dealer", "wall_seconds": time.Since(start).Seconds()} {
		result[k] = v
	}
	return result
}
func TestGeneralCoxFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_GENERAL_COX_INPUT")
	if path == "" {
		t.Skip("explicit general Cox fixture")
	}
	data, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var d generalCoxData
	if e = decodeDesignFixture(data, &d); e != nil {
		t.Fatal(e)
	}
	result := generalCox(t, d)
	encoded, e := json.Marshal(result)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(os.Getenv("DSVERT_P5_GENERAL_COX_OUTPUT"), encoded, 0600); e != nil {
		t.Fatal(e)
	}
}
