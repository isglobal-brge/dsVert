package fixed

import (
	"errors"
	"math/big"
)

// NonlinearBounds is conditional on a caller-proved Jacobian enclosure over
// the entire closed infinity-norm ball, not samples or a fitted Hessian alone.
// No private matrix is opened by this numerical library.
type NonlinearBounds struct {
	Radius, Contraction, Residual                       *big.Rat
	Coefficient, Covariance, StandardError, InverseNorm *big.Rat
}

// NonlinearCertificate applies the contraction mapping theorem to
// T(x)=x-B*F(x). For every x in the declared ball around the computed estimate,
// ||J(x)-A|| <= matrixError+jacobianVariation and ||F(center)-score|| <= scoreError.
// Then ||T'|| <= q and ||T(center)-center|| <= eta. If eta/(1-q)<=radius,
// T maps the ball into itself and has a unique root within that distance.
// Neumann's inverse bound also encloses J(root)^-1 relative to B.
// The covariance/SE interpretation requires that inverse Jacobian to be the
// model's covariance; sandwich and scaled covariances need their own graph.
func NonlinearCertificate(a, inverse Matrix, score []*big.Rat, matrixError, scoreError, jacobianVariation, radius *big.Rat) (NonlinearBounds, error) {
	n := len(a)
	if n == 0 || !validMatrix(a, n, n) || !validMatrix(inverse, n, n) || len(score) != n {
		return NonlinearBounds{}, errors.New("invalid nonlinear certificate dimensions")
	}
	for _, v := range []*big.Rat{matrixError, scoreError, jacobianVariation, radius} {
		if v == nil || v.Sign() < 0 {
			return NonlinearBounds{}, errors.New("invalid nonlinear enclosure")
		}
	}
	if radius.Sign() == 0 {
		return NonlinearBounds{}, errors.New("nonlinear enclosure needs a positive radius")
	}
	for _, v := range score {
		if v == nil {
			return NonlinearBounds{}, errors.New("missing nonlinear score")
		}
	}
	residualMatrix := product(inverse, a)
	for i := range residualMatrix {
		for j := range residualMatrix[i] {
			residualMatrix[i][j].Neg(residualMatrix[i][j])
			if i == j {
				residualMatrix[i][j].Add(residualMatrix[i][j], R(1, 1))
			}
		}
	}
	bnorm := norm(inverse)
	q := add(norm(residualMatrix), mul(bnorm, add(matrixError, jacobianVariation)))
	if q.Cmp(R(1, 1)) >= 0 {
		return NonlinearBounds{}, errors.New("Jacobian enclosure cannot certify contraction")
	}
	eta := R(0, 1)
	for _, row := range inverse {
		r := R(0, 1)
		for j, v := range row {
			r.Add(r, mul(v, score[j]))
		}
		eta = max(eta, abs(r))
	}
	eta.Add(eta, mul(bnorm, scoreError))
	distance := div(eta, sub(R(1, 1), q))
	if distance.Cmp(radius) > 0 {
		return NonlinearBounds{}, errors.New("solver residual leaves the certified ball")
	}
	covariance := div(mul(bnorm, q), sub(R(1, 1), q))
	se := R(0, 1)
	for i := range inverse {
		lower := sub(inverse[i][i], covariance)
		if lower.Sign() <= 0 {
			return NonlinearBounds{}, errors.New("variance enclosure reaches zero")
		}
		root := sqrtLower(lower, 128)
		if root.Sign() == 0 {
			return NonlinearBounds{}, errors.New("variance needs greater certificate precision")
		}
		se = max(se, div(covariance, mul(R(2, 1), root)))
	}
	return NonlinearBounds{rat(radius), q, eta, distance, covariance, se, div(bnorm, sub(R(1, 1), q))}, nil
}

// NonlinearObjectiveError transports a likelihood/deviance evaluation at the
// computed estimate to the certified root. gradientError is an l1 bound and
// curvature bounds sum_ij |H_ij| throughout the same ball. Taylor's integral
// remainder then contributes at most curvature*distance^2/2. This does not
// infer an objective from a GEE estimating equation or from its Jacobian.
func NonlinearObjectiveError(gradient []*big.Rat, gradientError, curvature, distance, evaluationError *big.Rat) (*big.Rat, error) {
	if len(gradient) == 0 {
		return nil, errors.New("missing objective gradient")
	}
	for _, v := range []*big.Rat{gradientError, curvature, distance, evaluationError} {
		if v == nil || v.Sign() < 0 {
			return nil, errors.New("invalid objective enclosure")
		}
	}
	norm := rat(gradientError)
	for _, v := range gradient {
		if v == nil {
			return nil, errors.New("missing objective gradient component")
		}
		norm.Add(norm, abs(v))
	}
	return add(evaluationError, add(mul(norm, distance), div(mul(curvature, mul(distance, distance)), R(2, 1)))), nil
}
