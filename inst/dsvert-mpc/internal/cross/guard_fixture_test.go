//go:build dsvert_p5_test

package cross

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"io"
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

func TestGuardMatrixProduct(t *testing.T) {
	f := NewGuardFixture(t, 3)
	a, b := guardZeros(9), guardZeros(9)
	for i := range a {
		a[i].SetInt64(int64(i - 4))
		b[i].SetInt64(int64((i*i+3)%11 - 5))
	}
	sa, sb := f.Share(t, a, 0), f.Share(t, b, 1)
	out := f.MatMul(t, sa, sb, 3)
	for j := 0; j < 3; j++ {
		for k := 0; k < 3; k++ {
			want := new(big.Int)
			for l := 0; l < 3; l++ {
				want.Add(want, new(big.Int).Mul(a[3*j+l], b[3*l+k]))
			}
			if guardOpen(f, out, 3*j+k).Cmp(want) != 0 {
				t.Fatal("noncommuting shared matrix product")
			}
		}
	}
}
func TestGuardArithmeticCorrelated(t *testing.T) {
	f := NewGuardFixture(t, 2)
	z := [][]*big.Int{guardZeros(16), guardZeros(16)}
	c00, c01, c11 := new(big.Int), new(big.Int), new(big.Int)
	for i := range z[0] {
		z[0][i].SetInt64(1 << 28)
		z[1][i].SetInt64(375809638)
		if i%2 != 0 {
			z[1][i].SetInt64(-53687091)
		}
		c00.Add(c00, new(big.Int).Mul(z[0][i], z[0][i]))
		c01.Add(c01, new(big.Int).Mul(z[0][i], z[1][i]))
		c11.Add(c11, new(big.Int).Mul(z[1][i], z[1][i]))
	}
	x, r, h := f.Arithmetic(t, z, []int{0, 1}, 30)
	// Independent exact 2x2 inverse, used only by the synthetic observer AFTER
	// the protected computation. The two-level span has leverage exactly 1/8.
	det := new(big.Int).Sub(new(big.Int).Mul(c00, c11), new(big.Int).Mul(c01, c01))
	numerators := []*big.Int{c11, new(big.Int).Neg(c01), new(big.Int).Neg(c01), c00}
	for i, v := range numerators {
		target := new(big.Rat).SetFrac(new(big.Int).Lsh(v, 100), det)
		difference := new(big.Rat).Sub(new(big.Rat).SetInt(guardOpen(f, x, i)), target)
		if difference.Abs(difference).Cmp(big.NewRat(64, 1)) > 0 {
			t.Fatal("protected correlated inverse differs from rational reference")
		}
		if new(big.Int).Abs(guardOpen(f, r, i)).Cmp(big.NewInt(1023)) > 0 {
			t.Fatal("correlated exact residual")
		}
	}
	for i := range h[0] {
		gap := new(big.Int).Sub(guardOpen(f, h, i), big.NewInt(8192))
		if gap.Abs(gap).Cmp(big.NewInt(2)) > 0 {
			t.Fatal("correlated leverage")
		}
	}
}

func TestGuardThreeMatrixProduct(t *testing.T) {
	// p=21 crosses the 8192-slot tile boundary partway through a matrix row.
	for _, p := range []int{2, 21} {
		f := NewGuardFixture(t, p, 3)
		a, b := guardZeros(p*p), guardZeros(p*p)
		for i := range a {
			a[i].SetInt64(int64((i*3+1)%17 - 8))
			b[i].SetInt64(int64((i*i+2)%19 - 9))
		}
		got := f.MatMul(t, f.Share(t, a, 0), f.Share(t, b, 2), p)
		for j := 0; j < p; j++ {
			for k := 0; k < p; k++ {
				sum, want := new(big.Int), new(big.Int)
				for o := 0; o < 3; o++ {
					sum.Add(sum, got[o][j*p+k])
				}
				for l := 0; l < p; l++ {
					want.Add(want, new(big.Int).Mul(a[j*p+l], b[l*p+k]))
				}
				if f.mod(sum).Cmp(f.mod(want)) != 0 {
					t.Fatal("three-owner matrix product", p, j, k)
				}
			}
		}
	}
}
func TestGuardCondensed(t *testing.T) {
	f := NewGuardFixture(t, 3, 3)
	a := []*big.Int{big.NewInt(2), big.NewInt(-7), big.NewInt(11)}
	b := []*big.Int{big.NewInt(5), big.NewInt(3), big.NewInt(-2)}
	u := f.Upload(t, 0, a, 2)
	v := f.Upload(t, 0, a[:2], 2)
	result := f.reply(t, []GuardUpload{u, v}, [][]*big.Int{b, b[:2]}, 2, true)
	sum := new(big.Int)
	for o := range result {
		if len(result[o]) != 1 {
			t.Fatal("row products were not condensed")
		}
		sum.Add(sum, result[o][0])
	}
	if f.mod(sum).Cmp(f.mod(big.NewInt(-44))) != 0 {
		t.Fatal("condensed multi-block exact product")
	}
}

func TestGuardRandomFullRead(t *testing.T) {
	// Requests straddle the buffer boundary and exceed the buffer size. The
	// sampler's Read contract must deliver every original byte in order.
	data := make([]byte, 200003)
	for i := range data {
		data[i] = byte(i*71 + 3)
	}
	reader := guardRandom{bufio.NewReaderSize(bytes.NewReader(data), 128)}
	widths := []int{1, 127, 3, 2000, 11, 64, 129}
	for offset, step := 0, 0; offset < len(data); step++ {
		count := min(widths[step%len(widths)], len(data)-offset)
		got := make([]byte, count)
		if n, err := reader.Read(got); n != count || err != nil || !bytes.Equal(got, data[offset:offset+count]) {
			t.Fatal("buffered OS-byte reader changed the stream", offset, n, err)
		}
		offset += count
	}
	if n, err := reader.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatal("reader EOF", n, err)
	}
}
