//go:build dsvert_p5_test

package cross

import (
	"fmt"
	"math"
	"math/big"
	"testing"
)

func TestCoxGapTotals(t *testing.T) {
	for _, owners := range []int{2, 3} {
		for _, variant := range []string{"split", "strata-owner", "efron-status", "exact-status"} {
			t.Run(fmt.Sprintf("%s-%d", variant, owners), func(t *testing.T) {
				d := coxCheckData(owners)
				d.Cap = 4
				switch variant {
				case "split":
					d.EntryOwner = owners - 1
					for _, v := range d.Time {
						d.Entry = append(d.Entry, math.Max(0, v-5))
					}
				case "strata-owner":
					d.StrataOwner = owners - 1
					for i := range d.X {
						d.Strata = append(d.Strata, (i/3)%2)
					}
				case "efron-status":
					d.StatusOwner = owners - 1
					d.Ties = "efron"
				case "exact-status":
					d.StatusOwner = owners - 1
					d.Ties = "exact"
				}
				if variant == "efron-status" || variant == "exact-status" {
					d.Events = 0
					for i := range d.X {
						d.Time[i] = float64(i/4 + 1)
						d.Status[i] = 0
						if i/4 < 4 && i%4 <= i/4 {
							d.Status[i] = 1
							d.Events++
						}
					}
				}
				fixtureRequire(t, d.validate())
				if d.route() != "share" {
					t.Fatal(d.route())
				}
				f := NewScaleFixture(t, ScalePlan{owners, 224, 192, 100000000})
				r := &coxRouter{f: f}
				beta := []*big.Rat{big.NewRat(1, 32), big.NewRat(-1, 64)}
				v := coxEvaluate(t, r, d, beta, true)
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
				want := uint64(6)
				if d.Ties == "exact" {
					want = 7
				}
				if f.Totals != want {
					t.Fatalf("unexpected aggregate exits %d", f.Totals)
				}
				wantDecisions := uint64(1)
				if variant == "strata-owner" {
					wantDecisions = 0
				}
				if r.decisions != wantDecisions || (r.comparisons > 0) != (variant == "split") {
					t.Fatal("unexpected comparison/decision openings")
				}
				t.Logf("PASS score/info/loglik; routes=%d comparison_bits=%d decision_bits=%d", r.routes, r.comparisons, r.decisions)
			})
		}
	}
}

func TestCoxGapCapRoutes(t *testing.T) {
	for _, owners := range []int{2, 3} {
		for _, ties := range []string{"efron", "exact"} {
			t.Run(fmt.Sprintf("%s-%d", ties, owners), func(t *testing.T) {
				d := coxCheckData(owners)
				d.StatusOwner = owners - 1
				d.Ties = ties
				d.Cap = 2
				result := coxFit(t, d)
				if result["route"] != "engine: tie above public cap" || result["completed"] != false {
					t.Fatal("private-status cap lost retained-engine selector")
				}
			})
		}
	}
}
