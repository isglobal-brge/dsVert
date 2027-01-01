//go:build dsvert_p5_test

package cross

import (
	"math"
	"math/big"
	"testing"
)

func TestCoxExactCapFour(t *testing.T) {
	for _, owners := range []int{2, 3} {
		t.Run(string(rune('0'+owners)), func(t *testing.T) {
			d := coxCheckData(owners)
			d.Ties = "exact"
			d.Cap = 4
			d.Events = 8
			for i := range d.X {
				d.Time[i] = float64(i/4 + 1)
				d.Status[i] = 0
				if i < 8 {
					d.Status[i] = 1
				}
			}
			f := NewScaleFixture(t, ScalePlan{owners, 256, 192, 100000000})
			r := coxRouter{f: f}
			beta := []*big.Rat{big.NewRat(1, 32), big.NewRat(-1, 64)}
			v := coxEvaluate(t, &r, d, beta, true)
			u, I, ll := coxClear(d, []float64{1.0 / 32, -1.0 / 64})
			for j := range u {
				if math.Abs(srfloat(v.Score[j].Value)-u[j]) > 1e-10 {
					t.Fatal("cap-four score")
				}
				for k := range u {
					if math.Abs(srfloat(v.Information[j][k].Value)-I[j][k]) > 1e-9 {
						t.Fatal("cap-four information")
					}
				}
			}
			if math.Abs(srfloat(v.Loglik.Value)-ll) > 1e-10 {
				t.Fatal("cap-four likelihood")
			}
		})
	}
}
