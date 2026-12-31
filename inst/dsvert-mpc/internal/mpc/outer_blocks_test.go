//go:build dsvert_p5_test

package mpc

import "math/big"

// Structural zeros follow from mutually exclusive group indicators. Using
// them does not reveal group memberships or any nonlinear group moments.
func (m outerMixed) randomPair(j, k int) bool {
	if m.d.Structure == "slope" {
		return j/2 == k/2
	}
	return j == k || (j < m.na) != (k < m.na)
}
func (m outerMixed) hessianUpper() *big.Rat {
	v := 32*m.n + 64
	if m.d.Family == "binomial" {
		v = m.n/2 + 64
	}
	return big.NewRat(int64(v), 1)
}

// The validated public covariance box also bounds H >= G^-1. Keeping its
// actual row-norm bound avoids charging every iterate for the full band.
func (m outerMixed) covarianceUpper(theta []pqlInterval) *big.Rat {
	upper := new(big.Rat)
	cross := new(big.Rat)
	if m.d.Structure == "slope" {
		cross.Abs(theta[2].lo)
		if new(big.Rat).Abs(theta[2].hi).Cmp(cross) > 0 {
			cross.Abs(theta[2].hi)
		}
	}
	for j := 0; j < 2; j++ {
		row := new(big.Rat).Add(theta[j].hi, cross)
		if row.Cmp(upper) > 0 {
			upper.Set(row)
		}
	}
	if upper.Cmp(big.NewRat(1, 2)) > 0 {
		upper.SetFrac64(1, 2)
	}
	return upper
}
func (m outerMixed) conditionalInverse(a outerAlgebra, H [][]outerValue, logdet bool, covarianceUpper *big.Rat) ([][]outerValue, outerValue) {
	lower, upper := new(big.Rat).Inv(covarianceUpper), m.hessianUpper()
	out := a.zeros(m.q, m.q)
	ld := a.num(0)
	if m.d.Structure == "slope" {
		for j := 0; j < m.q; j += 2 {
			block := [][]outerValue{{H[j][j], H[j][j+1]}, {H[j+1][j], H[j+1][j+1]}}
			inverse, log := a.inverse(block, lower, upper, logdet)
			ld = a.plus(ld, log)
			for k := 0; k < 2; k++ {
				for l := 0; l < 2; l++ {
					out[j+k][j+l] = inverse[k][l]
				}
			}
		}
		return out, ld
	}
	// A single stable inverse enclosure covers the entire crossed block.
	return a.inverse(H, lower, upper, logdet)
}
