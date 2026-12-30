package ot

import (
	"github.com/markkurossi/mpc/ot"
	"math/rand"
	"testing"
)

func transposeReference(labels []ot.Label, buf []byte, w int) {
	for i := range labels {
		labels[i] = ot.Label{}
		for j := 0; j < 128; j++ {
			b := uint64(buf[j*w+i/8] >> uint(i%8) & 1)
			if j < 64 {
				labels[i].D0 |= b << uint(j)
			} else {
				labels[i].D1 |= b << uint(j-64)
			}
		}
	}
}
func TestTransposeMatchesReference(t *testing.T) {
	r := rand.New(rand.NewSource(5305))
	for _, n := range []int{1, 7, 8, 9, 63, 64, 127, 128, 129, 511, 512} {
		w := (n + 7) / 8
		buf := make([]byte, 128*w)
		r.Read(buf)
		got, want := make([]ot.Label, n), make([]ot.Label, n)
		iknpCreateLabels(got, buf, w)
		transposeReference(want, buf, w)
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("transpose differs at n=%d row=%d", n, i)
			}
		}
	}
}
func BenchmarkTranspose(b *testing.B) {
	buf := make([]byte, 8192)
	rand.New(rand.NewSource(5305)).Read(buf)
	labels := make([]ot.Label, 512)
	b.SetBytes(8192)
	b.ReportAllocs()
	for b.Loop() {
		iknpCreateLabels(labels, buf, 64)
	}
}
func BenchmarkGF128(b *testing.B) {
	a, c := gfElem{0x123456789abcdef, 0xfedcba9876543210}, gfElem{3, 5}
	for b.Loop() {
		a = gfMul(a, c)
	}
	gfSink = a
}

var gfSink gfElem

func TestGF128MatchesPortable(t *testing.T) {
	r := rand.New(rand.NewSource(5305))
	for i := 0; i < 10000; i++ {
		a, c := gfElem{r.Uint64(), r.Uint64()}, gfElem{r.Uint64(), r.Uint64()}
		if gfMul(a, c) != gfMulPortable(a, c) {
			t.Fatal("GF product differs")
		}
	}
}
