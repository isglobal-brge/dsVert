package cross

import (
	"bytes"
	"math/big"
	"math/bits"
	"testing"
)

func TestPolynomialWireCompatibility(t *testing.T) {
	p, err := profileAtWidth(big.NewInt(100), 31)
	require(t, err)
	par := p.Params[0]
	v := par.RingQ().NewPoly()
	var reference []byte
	bit := 0
	for j, q := range par.Q() {
		width := bits.Len64(q - 1)
		reference = append(reference, make([]byte, par.N()*width/8)...)
		for i := range v.Coeffs[j] {
			x := []uint64{0, 1, q - 1, uint64(i*17939) % q}[i%4]
			v.Coeffs[j][i] = x
			for k := 0; k < width; k++ {
				reference[bit>>3] |= byte((x>>k)&1) << (bit & 7)
				bit++
			}
		}
	}
	encoded := pack(par, v)
	if !bytes.Equal(encoded, reference) {
		t.Fatal("polynomial wire changed")
	}
	got, err := unpack(par, reference)
	require(t, err)
	if !v.Equal(&got) {
		t.Fatal("polynomial codec round trip")
	}
	for i := range encoded {
		encoded[i] = 255
	}
	if _, err := unpack(par, encoded); err == nil {
		t.Fatal("accepted noncanonical polynomial")
	}
}

func BenchmarkPolynomialCodec(b *testing.B) {
	p, err := profileAtWidth(big.NewInt(100), 31)
	if err != nil {
		b.Fatal(err)
	}
	par := p.Params[0]
	v := par.RingQ().NewPoly()
	for j, q := range par.Q() {
		for i := range v.Coeffs[j] {
			v.Coeffs[j][i] = q - 1 - uint64(i)
		}
	}
	encoded := pack(par, v)
	b.Run("pack", func(b *testing.B) {
		b.SetBytes(int64(len(encoded)))
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = pack(par, v)
		}
	})
	b.Run("unpack", func(b *testing.B) {
		b.SetBytes(int64(len(encoded)))
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := unpack(par, encoded); err != nil {
				b.Fatal(err)
			}
		}
	})
}
