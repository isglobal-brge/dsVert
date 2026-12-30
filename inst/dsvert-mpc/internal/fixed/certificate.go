package fixed

import (
	"errors"
	"math/big"
)

type Matrix [][]*big.Rat

func norm(a Matrix) *big.Rat {
	result := R(0, 1)
	for _, row := range a {
		sum := R(0, 1)
		for _, v := range row {
			sum.Add(sum, abs(v))
		}
		result = max(result, sum)
	}
	return result
}
func product(a, b Matrix) Matrix {
	out := make(Matrix, len(a))
	for i := range out {
		out[i] = make([]*big.Rat, len(b[0]))
		for j := range out[i] {
			out[i][j] = R(0, 1)
			for k := range b {
				out[i][j].Add(out[i][j], mul(a[i][k], b[k][j]))
			}
		}
	}
	return out
}
func validMatrix(a Matrix, n, m int) bool {
	if len(a) != n {
		return false
	}
	for _, row := range a {
		if len(row) != m {
			return false
		}
		for _, v := range row {
			if v == nil {
				return false
			}
		}
	}
	return true
}
func sqrtLower(x *big.Rat, bits uint) *big.Rat {
	if x.Sign() <= 0 {
		return R(0, 1)
	}
	n := new(big.Int).Lsh(new(big.Int).Set(x.Num()), 2*bits)
	n.Quo(n, x.Denom())
	n.Sqrt(n)
	return new(big.Rat).SetFrac(n, new(big.Int).Lsh(big.NewInt(1), bits))
}

type LinearBounds struct {
	InverseNorm, Coefficient, Covariance, StandardError *big.Rat
	InverseResidual                                     *big.Rat
}

// LinearCertificate uses an approximate inverse and solution, with exact
// residuals, to bound a linear solve and covariance. MatrixError is an infinity
// norm bound, ScoreError a vector infinity norm bound. This is not a nonlinear
// family certificate and must not be relabelled as one. In phase 5 these clear
// matrix fixtures are tests only: M remains inside the engine in every fit.
func LinearCertificate(a, inverse Matrix, score, beta []*big.Rat, matrixError, scoreError *big.Rat) (LinearBounds, error) {
	n := len(a)
	if n == 0 || !validMatrix(a, n, n) || !validMatrix(inverse, n, n) || len(score) != n || len(beta) != n || matrixError == nil || scoreError == nil || matrixError.Sign() < 0 || scoreError.Sign() < 0 {
		return LinearBounds{}, errors.New("invalid linear certificate inputs")
	}
	for i := range beta {
		if beta[i] == nil || score[i] == nil {
			return LinearBounds{}, errors.New("missing solve value")
		}
	}
	ba := product(inverse, a)
	for i := range ba {
		for j := range ba[i] {
			ba[i][j].Neg(ba[i][j])
			if i == j {
				ba[i][j].Add(ba[i][j], R(1, 1))
			}
		}
	}
	bnorm := norm(inverse)
	q := add(norm(ba), mul(bnorm, matrixError))
	if q.Cmp(R(1, 1)) >= 0 {
		return LinearBounds{}, errors.New("inverse residual cannot certify conditioning")
	}
	invBound := div(bnorm, sub(R(1, 1), q))
	residual, betaNorm := R(0, 1), R(0, 1)
	for i := range beta {
		r := rat(score[i])
		for j := range beta {
			r.Sub(r, mul(a[i][j], beta[j]))
		}
		residual = max(residual, abs(r))
		betaNorm = max(betaNorm, abs(beta[i]))
	}
	coefficient := mul(invBound, add(add(residual, scoreError), mul(matrixError, betaNorm)))
	covariance := div(mul(bnorm, q), sub(R(1, 1), q))
	se := R(0, 1)
	for i := range inverse {
		lower := sub(inverse[i][i], covariance)
		if lower.Sign() <= 0 {
			return LinearBounds{}, errors.New("variance interval reaches zero")
		}
		root := sqrtLower(lower, 128)
		if root.Sign() == 0 {
			return LinearBounds{}, errors.New("variance needs greater certificate precision")
		}
		se = max(se, div(covariance, mul(R(2, 1), root)))
	}
	return LinearBounds{invBound, coefficient, covariance, se, q}, nil
}

// Coverage prevents a partial error budget from being reported as a whole-fit
// certificate. Each family builder must supply the actual bound for every
// component; this structure does not prove a caller's unimplemented component.
type ErrorComponent struct{ Coefficient, StandardError, Objective *big.Rat }
type Certificate struct {
	Complete, Pass                        bool
	Coefficient, StandardError, Objective *big.Rat
	Missing                               []string
}

var coverage = []string{"input-quantization", "local-factor-evaluation", "chain-reduction", "mpc-arithmetic", "approximation", "solver-conditioning", "release-conversion"}

// objectiveMagnitude is the magnitude of the computed objective, not the
// unavailable exact reference. Its error interval supplies a lower bound for
// |reference|, so relative tolerance cannot grow with approximation error.
func Assemble(components map[string]ErrorComponent, objectiveMagnitude *big.Rat) (Certificate, error) {
	if objectiveMagnitude == nil || objectiveMagnitude.Sign() < 0 {
		return Certificate{}, errors.New("invalid objective magnitude")
	}
	out := Certificate{Coefficient: R(0, 1), StandardError: R(0, 1), Objective: R(0, 1)}
	known := make(map[string]bool, len(coverage))
	for _, name := range coverage {
		known[name] = true
	}
	for name := range components {
		if !known[name] {
			return Certificate{}, errors.New("unrecognized certificate contribution")
		}
	}
	for _, name := range coverage {
		c, ok := components[name]
		if !ok {
			out.Missing = append(out.Missing, name)
			continue
		}
		if c.Coefficient == nil || c.StandardError == nil || c.Objective == nil || c.Coefficient.Sign() < 0 || c.StandardError.Sign() < 0 || c.Objective.Sign() < 0 {
			return Certificate{}, errors.New("invalid error component")
		}
		out.Coefficient.Add(out.Coefficient, c.Coefficient)
		out.StandardError.Add(out.StandardError, c.StandardError)
		out.Objective.Add(out.Objective, c.Objective)
	}
	out.Complete = len(out.Missing) == 0
	target := R(1, 100000000)
	referenceMagnitudeLower := max(R(0, 1), sub(objectiveMagnitude, out.Objective))
	out.Pass = out.Complete && out.Coefficient.Cmp(target) <= 0 && out.StandardError.Cmp(target) <= 0 && out.Objective.Cmp(mul(target, max(R(1, 1), referenceMagnitudeLower))) <= 0
	return out, nil
}
