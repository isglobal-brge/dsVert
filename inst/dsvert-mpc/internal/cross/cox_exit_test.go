//go:build dsvert_p5_test

package cross

import (
	"math/big"
	"testing"
)

func coxScoreExit(t *testing.T, f *ScaleFixture, residual ScaleValue, columns [][]*big.Rat, owners []int) []ScaleTotal {
	values := f.OwnerProducts(t, residual, columns, owners, scaleRat(-1), scaleRat(1), true)
	out := make([]ScaleTotal, len(values))
	for j := range values {
		out[j] = f.Total(t, values[j])
	}
	return out
}

// Form the complete information entry in shares before the S4 total exit.
// Q's batched condensed products reuse each upload for the whole matrix row.
func coxInformationRow(t *testing.T, f *ScaleFixture, mx, a ScaleValue, columns [][]*big.Rat, owners []int, means []ScaleValue) []ScaleTotal {
	left := f.OwnerProducts(t, mx, columns, owners, scaleRat(-1), scaleRat(1), true)
	right := f.ProductSums(t, a, means)
	out := make([]ScaleTotal, len(left))
	for k := range out {
		out[k] = f.Total(t, f.Sub(t, left[k], right[k]))
	}
	return out
}

// The event and denominator contributions are never separate openings.
// Group's all-zero public index is just a local sum of each holder's shares.
func coxLikelihoodExit(t *testing.T, f *ScaleFixture, denominator, status ScaleValue, columns [][]*big.Rat, owners []int, beta []*big.Rat) ScaleTotal {
	values := []ScaleValue{f.Group(t, denominator, make([]int, denominator.Len()), 1)}
	coefficients := []*big.Rat{scaleRat(-1)}
	numerator := f.OwnerProducts(t, status, columns, owners, scaleRat(-1), scaleRat(1), true)
	for j := range beta {
		values = append(values, numerator[j])
		coefficients = append(coefficients, beta[j])
	}
	return f.linearTotal(t, values, coefficients)
}
