package fixed

import (
	"errors"
	"math/big"
)

// BreslowBounds supplies the family-specific whole-ball enclosure required by
// NonlinearCertificate. It applies to fixed risk sets with nonnegative weights,
// including Breslow ties, strata and start-stop intervals. Efron terms also
// have fixed nonnegative risk weights, one distribution per death, so the same
// enclosure applies with those denominators and unit term weights. Exact ties
// use the distribution over subsets, with subset covariate sums as its points:
// multiply xBound by the tie size and use one term per tied time.
// It is not a guard or
// a certificate for unimplemented entry/exit/local-factor arithmetic.
type BreslowBounds struct {
	Root                         NonlinearBounds
	JacobianVariation, Curvature *big.Rat
	Objective                    *big.Rat
}

// BreslowCertificate assumes |x_ij|<=xBound and total (possibly weighted)
// event count <=deaths. Each risk distribution has information d*Cov(x).
// Its derivative is d times a third central moment. Since |x_j-E x_j|<=2X,
// each entry changes by <=8*D*X^3*p*r on an infinity ball of radius r,
// and its row sum by <=8*D*X^3*p^2*r. Similarly sum_jk |I_jk|<=4*D*X^2*p^2.
// These hold throughout the ball, without a sampled Hessian or exp(eta) grid.
// matrixError and scoreError must already include every error at the centre;
// objectiveError bounds the evaluation of the actual partial log-likelihood.
func BreslowCertificate(information, inverse Matrix, score []*big.Rat,
	matrixError, scoreError, objectiveError, xBound, deaths, radius *big.Rat) (BreslowBounds, error) {
	for _, v := range []*big.Rat{xBound, deaths, objectiveError} {
		if v == nil || v.Sign() < 0 {
			return BreslowBounds{}, errors.New("invalid Breslow enclosure")
		}
	}
	if radius == nil || radius.Sign() <= 0 || xBound.Sign() == 0 || deaths.Sign() == 0 {
		return BreslowBounds{}, errors.New("Breslow enclosure needs positive radius, covariate and event bounds")
	}
	p := new(big.Rat).SetInt64(int64(len(information)))
	common := mul(deaths, mul(p, p))
	curvature := mul(R(4, 1), mul(common, mul(xBound, xBound)))
	variation := mul(R(2, 1), mul(curvature, mul(xBound, radius)))
	root, err := NonlinearCertificate(information, inverse, score, matrixError, scoreError, variation, radius)
	if err != nil {
		return BreslowBounds{}, err
	}
	objective, err := NonlinearObjectiveError(score, mul(p, scoreError), curvature, root.Coefficient, objectiveError)
	if err != nil {
		return BreslowBounds{}, err
	}
	return BreslowBounds{root, variation, curvature, objective}, nil
}
