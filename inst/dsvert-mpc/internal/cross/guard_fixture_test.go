//go:build dsvert_p5_test

package cross

import (
	"crypto/rand"
	"math/big"
	"testing"
)

func guardOpen(f *GuardFixture, s GuardShares, i int) *big.Int {
	v := f.mod(new(big.Int).Add(s[0][i], s[1][i]))
	if v.Cmp(new(big.Int).Rsh(new(big.Int).Set(f.P), 1)) > 0 {
		v.Sub(v, f.P)
	}
	return v
}
func TestGuardThreeTruncation(t *testing.T) {
	// Exercise the smallest J4 capacity, including positive masked sums above P/2.
	P := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 166), big.NewInt(1))
	for _, d := range []uint{1, 16, 40, 68} {
		for _, value := range []int64{-1234567, -1, 0, 1, 1234567} {
			for trial := 0; trial < 20; trial++ {
				x := big.NewInt(value)
				s := [3]*big.Int{}
				for i := 1; i < 3; i++ {
					s[i], _ = rand.Int(rand.Reader, P)
				}
				s[0] = new(big.Int).Sub(x, new(big.Int).Add(s[1], s[2]))
				s[0].Mod(s[0], P)
				out, msg := GuardTruncateThree(t, s, P, d, 100)
				if msg[0] == nil || msg[1] == nil {
					t.Fatal("missing directed owner-to-first messages")
				}
				sum := new(big.Int).Add(out[0], out[1])
				sum.Add(sum, out[2])
				gap := new(big.Int).Sub(sum, new(big.Int).Rsh(x, d))
				if gap.Sign() < 0 || gap.Cmp(big.NewInt(3)) > 0 {
					t.Fatal("J3 truncation identity")
				}
			}
		}
	}
}
func TestGuardHEProduct(t *testing.T) {
	f := NewGuardFixture(t, 3)
	a := []*big.Int{big.NewInt(-7), new(big.Int).Sub(f.P, big.NewInt(1)), big.NewInt(5)}
	b := []*big.Int{big.NewInt(9), new(big.Int).Sub(f.P, big.NewInt(2)), big.NewInt(-5)}
	for owner := 0; owner < 2; owner++ {
		u := f.Upload(t, owner, a)
		first := f.Return(t, []GuardUpload{u}, [][]*big.Int{b})
		second := f.Return(t, []GuardUpload{u}, [][]*big.Int{b})
		for i := range a {
			want := f.mod(new(big.Int).Mul(a[i], b[i]))
			got := f.mod(new(big.Int).Add(first[0][i], first[1][i]))
			if got.Cmp(want) != 0 {
				t.Fatalf("HE product at %d", i)
			}
			if first[owner][i].Cmp(second[owner][i]) == 0 {
				t.Fatal("reused mask")
			}
		}
	}
	for _, v := range []int64{-100000, -1, 0, 1, 100000} {
		s := f.Share(t, []*big.Int{big.NewInt(v)}, 0)
		tr := f.Truncate(s, 16)
		gap := new(big.Int).Sub(guardOpen(f, tr, 0), new(big.Int).Quo(big.NewInt(v), big.NewInt(1<<16)))
		if new(big.Int).Abs(gap).Cmp(big.NewInt(1)) > 0 {
			t.Fatal("MZ truncation")
		}
	}
	t.Logf("N=%d lanes=%d field_bits=%d cost=%+v", f.Profile.Params[0].N(), len(f.lanes), f.P.BitLen(), f.Cost)
}

func TestGuardArithmeticIdentity(t *testing.T) {
	f := NewGuardFixture(t, 2)
	z := [][]*big.Int{guardZeros(16), guardZeros(16)}
	for i := range z[0] {
		z[0][i].SetInt64(1 << 28)
		z[1][i].SetInt64(1 << 28)
		if i%2 != 0 {
			z[1][i].Neg(z[1][i])
		}
	}
	x, r, h := f.Arithmetic(t, z, []int{0, 1}, 30)
	for i := 0; i < 4; i++ {
		want := int64(0)
		if i%3 == 0 {
			want = 1 << 40
		}
		gap := new(big.Int).Sub(guardOpen(f, x, i), big.NewInt(want))
		if new(big.Int).Abs(gap).Cmp(big.NewInt(4)) > 0 {
			t.Fatal("protected inverse on identity")
		}
		if new(big.Int).Abs(guardOpen(f, r, i)).Cmp(big.NewInt(1023)) > 0 {
			t.Fatal("protected exact residual")
		}
	}
	for i := range h[0] {
		gap := new(big.Int).Sub(guardOpen(f, h, i), big.NewInt(8192))
		if new(big.Int).Abs(gap).Cmp(big.NewInt(2)) > 0 {
			t.Fatal("protected leverage identity")
		}
	}
}
