//go:build dsvert_p5_test

package cross

import (
	"math/big"
	"testing"
)

func TestCoxAbsoluteObjectiveCertificate(t *testing.T) {
	d := coxData{Events: 10, Ties: "breslow"}
	v := coxEvaluation{
		Score:       []ScaleTotal{{scaleRat(0), scaleRat(0)}},
		Information: [][]ScaleTotal{{{scaleRat(1), scaleRat(0)}}},
		Loglik:      ScaleTotal{scaleRat(-10000), big.NewRat(1, 1000000)},
	}
	// Relative 1e-8 would admit this likelihood error; absolute 1e-8 must
	// instead request another precision step before any completed result.
	if _, err := coxFinish(d, []*big.Rat{scaleRat(0)}, v); err == nil {
		t.Fatal("relative-only likelihood enclosure accepted")
	}
	v.Loglik.Error = big.NewRat(1, 1000000000000)
	if _, err := coxFinish(d, []*big.Rat{scaleRat(0)}, v); err != nil {
		t.Fatal(err)
	}
}
