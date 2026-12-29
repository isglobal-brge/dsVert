package main

import (
	"math/big"
	"testing"
)

var sparseWeightSink [][]*big.Int

// Reproduce the former zero-filled construction for a public information
// layout. Both variants perform the same local-value admission checks.
func BenchmarkPackedWeights(b *testing.B) {
	s := &crossSession{spec: crossSpec{Rows: 10000, Packing: 4,
		Inputs: make([]string, 143), Totals: make([]crossTotal, 176)},
		maximum: big.NewInt(100), norms: map[string]*big.Int{}}
	w := make([]*big.Int, 2048)
	for i := range w {
		w[i] = big.NewInt(1)
	}
	for i := range s.spec.Totals {
		s.spec.Totals[i].Weights = make([]string, 143)
		if i < 16 {
			s.spec.Totals[i].Weights[0] = "w"
		}
	}
	weights := map[string][]*big.Int{"w": w}
	for _, sparse := range []bool{false, true} {
		name := "former"
		if sparse {
			name = "sparse"
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for k := 0; k < b.N; k++ {
				if sparse {
					var err error
					sparseWeightSink, err = s.packedWeights(weights)
					if err != nil {
						b.Fatal(err)
					}
				} else {
					v := make([][]*big.Int, len(s.spec.Totals))
					checked := false
					for i, out := range s.spec.Totals {
						v[i] = make([]*big.Int, len(w))
						for j := range v[i] {
							v[i][j] = new(big.Int)
						}
						if out.Weights[0] != "" {
							if !checked {
								if err := s.checkSpan(w, crossSpan{length: len(w)}, "0/w"); err != nil {
									b.Fatal(err)
								}
								checked = true
							}
							copy(v[i], w)
						}
					}
					sparseWeightSink = v
				}
			}
		})
	}
}
