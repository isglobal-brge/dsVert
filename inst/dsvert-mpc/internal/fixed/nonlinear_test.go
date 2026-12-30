package fixed

import (
	"math/big"
	"testing"
)

func TestNonlinearRootCertificate(t *testing.T) {
	// F(x)=x^2-2, with a rational center and a whole-ball derivative bound.
	center := R(141421356, 100000000)
	a := Matrix{{mul(R(2, 1), center)}}
	b := Matrix{{div(R(1, 1), a[0][0])}}
	score := []*big.Rat{sub(mul(center, center), R(2, 1))}
	radius := R(1, 100000000)
	cert, err := NonlinearCertificate(a, b, score, R(0, 1), R(0, 1), mul(R(2, 1), radius), radius)
	if err != nil {
		t.Fatal(err)
	}
	root := sqrtLower(R(2, 1), 160)
	delta := add(abs(sub(root, center)), ULP(160))
	if delta.Cmp(cert.Coefficient) > 0 || cert.Coefficient.Cmp(R(1, 100000000)) > 0 {
		t.Fatal("root escaped certificate")
	}
	wantCov := div(R(1, 1), mul(R(2, 1), root))
	if abs(sub(wantCov, b[0][0])).Cmp(cert.Covariance) > 0 {
		t.Fatal("inverse escaped certificate")
	}
	// An exact synthetic objective has derivative F and Hessian 2*x.
	// No chain, local-factor or fixed-point evaluation error is present here.
	objective := func(x *big.Rat) *big.Rat { return sub(div(mul(mul(x, x), x), R(3, 1)), mul(R(2, 1), x)) }
	objectiveError, err := NonlinearObjectiveError(score, R(0, 1), mul(R(2, 1), add(center, radius)), cert.Coefficient, R(0, 1))
	if err != nil {
		t.Fatal(err)
	}
	if add(abs(sub(objective(root), objective(center))), mul(R(10, 1), ULP(160))).Cmp(objectiveError) > 0 {
		t.Fatal("objective escaped certificate")
	}
	parts := map[string]ErrorComponent{}
	for _, name := range coverage {
		parts[name] = ErrorComponent{R(0, 1), R(0, 1), R(0, 1)}
	}
	parts["solver-conditioning"] = ErrorComponent{cert.Coefficient, cert.StandardError, objectiveError}
	complete, err := Assemble(parts, abs(objective(center)))
	if err != nil || !complete.Pass {
		t.Fatal("exact synthetic root/inverse/objective certificate", err)
	}
	if _, err = NonlinearCertificate(a, b, score, R(0, 1), R(1, 100), mul(R(2, 1), radius), radius); err == nil {
		t.Fatal("large score error certified")
	}
	if _, err = NonlinearCertificate(a, b, score, R(0, 1), R(0, 1), R(4, 1), radius); err == nil {
		t.Fatal("noncontracting ball certified")
	}
}
