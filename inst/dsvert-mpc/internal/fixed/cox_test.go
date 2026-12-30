package fixed

import (
	"math/big"
	"testing"
)

func TestBreslowWholeBallCertificate(t *testing.T) {
	// Four tied events with x=(-1,-1,1,1) share the same risk set.
	// At beta=0 the exact score is 0, information is 4 and SE is 1/2.
	// Splitting this into two strata with one of each sign gives the same
	// information and the same exact root; the event-bound argument is unchanged.
	a, b := Matrix{{R(4, 1)}}, Matrix{{R(1, 4)}}
	bound, err := BreslowCertificate(a, b, []*big.Rat{R(0, 1)}, R(0, 1), R(0, 1),
		R(1, 1000000000000), R(1, 1), R(4, 1), R(1, 1000000000000))
	if err != nil {
		t.Fatal(err)
	}
	if bound.JacobianVariation.Cmp(R(32, 1000000000000)) != 0 || bound.Curvature.Cmp(R(16, 1)) != 0 {
		t.Fatal("Breslow whole-ball constants differ")
	}
	if bound.Root.Coefficient.Sign() != 0 || bound.Root.StandardError.Cmp(R(1, 100000000)) >= 0 || bound.Objective.Cmp(R(1, 1000000000000)) != 0 {
		t.Fatal("Breslow certificate differs")
	}
	if _, err = BreslowCertificate(a, b, []*big.Rat{R(1, 1)}, R(0, 1), R(0, 1),
		R(0, 1), R(1, 1), R(4, 1), R(1, 1000000000000)); err == nil {
		t.Fatal("uncertified solver residual passed")
	}
	if _, err = BreslowCertificate(a, b, []*big.Rat{R(0, 1)}, R(0, 1), R(0, 1),
		R(0, 1), R(1, 1), R(4, 1), R(1, 1)); err == nil {
		t.Fatal("uncontractive ball passed")
	}
}
