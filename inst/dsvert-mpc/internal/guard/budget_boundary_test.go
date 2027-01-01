//go:build dsvert_p5_test

package guard

import (
	"math/big"
	"testing"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
)

func TestGuardJ9Boundary(t *testing.T) {
	P := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 204), big.NewInt(1))
	for _, owners := range []int{2, 3} {
		for _, k := range []int{3, 5} {
			for _, rho := range []string{"1", "4"} {
				d, err := publicBudget(8, 2, owners, k)
				if err != nil {
					t.Fatal(err)
				}
				limit, err := d.limit(rho)
				if err != nil {
					t.Fatal(err)
				}
				scale := int64(65536)
				if owners == 3 {
					scale = 1024
				}
				boundary := int64(limit) - int64(k-1)*scale
				for _, gap := range []int64{-1, 0} {
					x, r, h := cross.GuardEmpty(4, owners), cross.GuardEmpty(4, owners), cross.GuardEmpty(8, owners)
					// A negative integer share tests the public power-of-two input reduction.
					h[0][0].SetInt64(-1 << 35)
					h[1][0].SetInt64((1 << 35) + boundary + gap)
					pass, _ := draftDecision(t, d, P, rho, x, r, h)
					if pass != (gap < 0) {
						t.Fatal("J9 strict boundary or upward units")
					}
				}
			}
		}
	}
}
