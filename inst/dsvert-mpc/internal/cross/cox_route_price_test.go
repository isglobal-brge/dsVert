//go:build dsvert_p5_test

package cross

import (
	"encoding/json"
	"math/big"
	"os"
	"testing"
	"time"
)

func TestCoxRoutingPriceFile(t *testing.T) {
	path := os.Getenv("DSVERT_COX_ROUTE_PRICE")
	if path == "" {
		t.Skip("explicit routing component price")
	}
	results := []map[string]any{}
	for _, n := range []int{1000, 10000, 100000} {
		for _, owners := range []int{2, 3} {
			f := NewScaleFixture(t, ScalePlan{owners, 48, 30, uint64(n)})
			r := coxRouter{f: f}
			setup := f.he.Cost.Bytes
			values := make([]*big.Rat, n)
			for i := range values {
				values[i] = big.NewRat(int64(2*(i%2)-1), 2)
			}
			a := f.Input(t, values, owners-1, scaleRat(-1), scaleRat(1))
			entry := f.he.Cost.Bytes - setup
			for _, kind := range []string{"permutation", "selection-replication"} {
				started := time.Now()
				before, ots := f.he.Cost, r.ots
				var b ScaleValue
				want := scaleRat(0)
				if kind == "permutation" {
					index := make([]int, n+1)
					for i := 0; i < n; i++ {
						index[i] = n - 1 - i
					}
					index[n] = -1
					b = r.permutation(t, a, index, 0)
				} else {
					index := make([]int, n)
					for i := range index {
						index[i] = i / 2
						if i%13 == 0 {
							index[i] = -1
						}
						if index[i] >= 0 {
							want.Add(want, values[index[i]])
						}
					}
					b = r.route(t, a, index, 0)
				}
				body := f.he.Cost.Bytes - before.Bytes
				rounds := f.he.Cost.Rounds - before.Rounds
				scaleAssert(t, f.Total(t, b), want)
				results = append(results, map[string]any{"scope": "one vector routing component, not a Cox fit", "kind": kind, "n": n, "owners": owners, "field_bits": f.he.P.BitLen(), "setup_bytes": setup, "input_bytes": entry, "routing_bytes": body, "routing_rounds": rounds, "routing_ots": r.ots - ots, "seconds": time.Since(started).Seconds(), "production_release": false})
			}
		}
	}
	raw, e := json.MarshalIndent(results, "", "  ")
	fixtureRequire(t, e)
	fixtureRequire(t, os.WriteFile(path, raw, 0600))
}
