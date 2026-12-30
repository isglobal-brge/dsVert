package fixed

import "testing"
import "math/big"

func TestLinearResidualCertificate(t *testing.T) {
	a := Matrix{{R(4, 1), R(1, 1)}, {R(1, 1), R(3, 1)}}
	b := Matrix{{R(3, 11), R(-1, 11)}, {R(-1, 11), R(4, 11)}}
	score := a[0]
	beta := []*big.Rat{R(1, 1), R(0, 1)}
	p, e := LinearCertificate(a, b, score, beta, R(0, 1), R(0, 1))
	if e != nil || p.Coefficient.Sign() != 0 || p.Covariance.Sign() != 0 || p.StandardError.Sign() != 0 {
		t.Fatal("exact solve", p, e)
	}
	// An exact rational nearby system supplies an independent perturbation check.
	eps := R(1, 1000000000000)
	p, e = LinearCertificate(a, b, score, beta, eps, eps)
	if e != nil {
		t.Fatal(e)
	}
	actual0 := div(sub(R(11, 1), eps), add(R(11, 1), mul(R(3, 1), eps)))
	actual1 := div(add(mul(R(5, 1), eps), mul(eps, eps)), add(R(11, 1), mul(R(3, 1), eps)))
	if abs(sub(actual0, beta[0])).Cmp(p.Coefficient) > 0 || abs(sub(actual1, beta[1])).Cmp(p.Coefficient) > 0 {
		t.Fatal("perturbation outside coefficient bound")
	}
	if _, e = LinearCertificate(a, b, score, beta, R(10, 1), R(0, 1)); e == nil {
		t.Fatal("uncertifiable conditioning accepted")
	}
}
func TestWholeFitCoverageCannotPassWithMissingWork(t *testing.T) {
	parts := map[string]ErrorComponent{}
	for _, name := range coverage {
		p, e := Assemble(parts, R(100, 1))
		if e != nil || p.Complete || p.Pass {
			t.Fatal("partial budget certified")
		}
		parts[name] = ErrorComponent{R(1, 100000000000), R(1, 100000000000), R(1, 10000000000)}
	}
	p, e := Assemble(parts, R(100, 1))
	if e != nil || !p.Pass {
		t.Fatal("complete fixture budget", e)
	}
	parts["local-factor-evaluation"] = ErrorComponent{R(1, 1000000), R(0, 1), R(0, 1)}
	p, e = Assemble(parts, R(100, 1))
	if e != nil || p.Pass {
		t.Fatal("uncovered local error accepted")
	}
}
