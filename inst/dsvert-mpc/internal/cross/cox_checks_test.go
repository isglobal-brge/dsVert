//go:build dsvert_p5_test

package cross

import (
	"math"
	"math/big"
	"testing"
)

func coxCheckData(owners int) coxData {
	d := coxData{Owners: owners, ColumnOwners: []int{0, owners - 1}, Events: 6, Ties: "breslow", Cap: 3}
	for i := 0; i < 24; i++ {
		d.X = append(d.X, []float64{float64(i%5-2) / 4, float64(i%7-3) / 4})
		d.Time = append(d.Time, float64(i/3+1))
		s := 0
		if i < 6 {
			s = 1
		}
		d.Status = append(d.Status, s)
	}
	return d
}

// Observer-only pooled equations, independent of routing and Newton
// identities. Exact subsets are enumerated only in this tiny oracle.
func coxClear(d coxData, beta []float64) ([]float64, [][]float64, float64) {
	p := len(beta)
	u := make([]float64, p)
	I := make([][]float64, p)
	for j := range I {
		I[j] = make([]float64, p)
	}
	ll := 0.0
	seen := map[[2]float64]bool{}
	for row, delta := range d.Status {
		if delta == 0 {
			continue
		}
		key := [2]float64{float64(d.stratum(row)), d.Time[row]}
		if seen[key] {
			continue
		}
		seen[key] = true
		risk, event := []int{}, []int{}
		for i := range d.X {
			if d.stratum(i) != d.stratum(row) {
				continue
			}
			if d.Time[i] >= d.Time[row] && (len(d.Entry) == 0 || d.Entry[i] < d.Time[row]) {
				risk = append(risk, i)
			}
			if d.Time[i] == d.Time[row] && d.Status[i] == 1 {
				event = append(event, i)
			}
		}
		for _, i := range event {
			for j, x := range d.X[i] {
				u[j] += x
				ll += x * beta[j]
			}
		}
		add := func(points [][]float64, weights []float64, mult float64) {
			s := 0.0
			m := make([]float64, p)
			h := make([][]float64, p)
			for j := range h {
				h[j] = make([]float64, p)
			}
			for i, x := range points {
				eta := 0.0
				for j := range x {
					eta += x[j] * beta[j]
				}
				w := math.Exp(eta) * weights[i]
				s += w
				for j := range x {
					m[j] += w * x[j]
					for k := range x {
						h[j][k] += w * x[j] * x[k]
					}
				}
			}
			ll -= mult * math.Log(s)
			for j := range u {
				u[j] -= mult * m[j] / s
				for k := range u {
					I[j][k] += mult * (h[j][k]/s - m[j]*m[k]/(s*s))
				}
			}
		}
		if d.Ties == "exact" {
			points := [][]float64{}
			weights := []float64{}
			var choose func(int, int, []float64)
			choose = func(start, left int, sum []float64) {
				if left == 0 {
					points = append(points, sum)
					weights = append(weights, 1)
					return
				}
				for k := start; k <= len(risk)-left; k++ {
					v := append([]float64(nil), sum...)
					for j := range v {
						v[j] += d.X[risk[k]][j]
					}
					choose(k+1, left-1, v)
				}
			}
			choose(0, len(event), make([]float64, p))
			add(points, weights, 1)
		} else {
			terms := 1
			if d.Ties == "efron" {
				terms = len(event)
			}
			for l := 0; l < terms; l++ {
				points := [][]float64{}
				weights := []float64{}
				for _, i := range risk {
					w := 1.0
					if d.Ties == "efron" && d.Time[i] == d.Time[row] && d.Status[i] == 1 {
						w -= float64(l) / float64(len(event))
					}
					points = append(points, d.X[i])
					weights = append(weights, w)
				}
				mult := 1.0
				if d.Ties == "breslow" {
					mult = float64(len(event))
				}
				add(points, weights, mult)
			}
		}
	}
	return u, I, ll
}
func TestCoxScaleTotals(t *testing.T) {
	for _, owners := range []int{2, 3} {
		for _, variant := range []string{"breslow", "efron", "strata", "start-stop", "status", "exact"} {
			t.Run(variant+string(rune('0'+owners)), func(t *testing.T) {
				d := coxCheckData(owners)
				if variant == "efron" || variant == "exact" {
					d.Ties = variant
				}
				if variant == "status" {
					d.StatusOwner = owners - 1
				}
				if variant == "strata" {
					for i := range d.X {
						d.Strata = append(d.Strata, (i/3)%2)
					}
				}
				if variant == "start-stop" {
					for _, v := range d.Time {
						d.Entry = append(d.Entry, math.Max(0, v-5))
					}
				}
				fixtureRequire(t, d.validate())
				f := NewScaleFixture(t, ScalePlan{owners, 224, 160, 100000000})
				r := coxRouter{f: f}
				beta := []*big.Rat{big.NewRat(1, 32), big.NewRat(-1, 64)}
				v := coxEvaluate(t, &r, d, beta, true)
				p := len(beta)
				opened := p + p*(p+1)/2 + 1
				if d.Ties == "exact" {
					opened = p + p*p + 1 // centre score, derivative probes, likelihood
				}
				if f.Totals != uint64(opened) {
					t.Fatalf("aggregate exits: got %d, want %d", f.Totals, opened)
				}
				u, I, ll := coxClear(d, []float64{1.0 / 32, -1.0 / 64})
				for j := range u {
					if math.Abs(srfloat(v.Score[j].Value)-u[j]) > 1e-10 {
						t.Fatalf("score %d: %g != %g", j, srfloat(v.Score[j].Value), u[j])
					}
					for k := range u {
						if math.Abs(srfloat(v.Information[j][k].Value)-I[j][k]) > 1e-9 {
							t.Fatalf("information %d,%d: %g != %g", j, k, srfloat(v.Information[j][k].Value), I[j][k])
						}
					}
				}
				if math.Abs(srfloat(v.Loglik.Value)-ll) > 1e-10 {
					t.Fatalf("likelihood %g != %g", srfloat(v.Loglik.Value), ll)
				}
			})
		}
	}
}
func TestCoxScaleRefusals(t *testing.T) {
	for _, name := range []string{"event-count", "status", "owner", "interval", "nonfinite", "design-box"} {
		d := coxCheckData(2)
		switch name {
		case "event-count":
			d.Events++
		case "status":
			d.Status[0] = 2
		case "owner":
			d.StatusOwner = 2
		case "interval":
			d.Entry = append([]float64(nil), d.Time...)
		case "nonfinite":
			d.Time[0] = math.NaN()
		case "design-box":
			d.X[0][0] = 2
		}
		if d.validate() == nil {
			t.Fatalf("named refusal %s", name)
		}
	}
	d := coxCheckData(3)
	d.Entry = make([]float64, len(d.X))
	d.EntryOwner = 1
	d.Ties = "exact" // combined split/exact keeps the existing engine route
	if d.route() == "share" {
		t.Fatal("unsupported combined split route bypassed gate")
	}
	d = coxCheckData(2)
	d.Ties = "exact"
	d.Cap = 0
	if d.route() == "share" {
		t.Fatal("missing exact cap accepted")
	}
}
