package main

import (
	"crypto/sha256"
	"encoding/binary"
	"math/rand"
	"testing"

	"github.com/markkurossi/mpc/ot"
)

// Independent shift-and-add implementation retained only as a test oracle
// and baseline benchmark. It is the pre-optimization implementation.
func exactFastGFReference(a, b gfElem) gfElem {
	var z gfElem
	v := a
	for i := 0; i < 128; i++ {
		var bit uint64
		if i < 64 {
			bit = (b.Lo >> uint(i)) & 1
		} else {
			bit = (b.Hi >> uint(i-64)) & 1
		}
		if bit == 1 {
			z.Lo ^= v.Lo
			z.Hi ^= v.Hi
		}
		carry := v.Hi >> 63
		v.Hi = (v.Hi << 1) | (v.Lo >> 63)
		v.Lo <<= 1
		if carry == 1 {
			v.Lo ^= 0x87
		}
	}
	return z
}

func TestExactFastKOSField(t *testing.T) {
	check := func(a, b gfElem) {
		t.Helper()
		want := exactFastGFReference(a, b)
		if got := gfMul(a, b); got != want {
			t.Fatalf("field product %x * %x = %x; want %x", a, b, got, want)
		}
		if got := gfMulPortable(a, b); got != want {
			t.Fatalf("portable product %x * %x = %x; want %x", a, b, got, want)
		}
	}
	values := []gfElem{{}, {Lo: 1, Hi: 0}, {Lo: ^uint64(0), Hi: ^uint64(0)}}
	for bit := 0; bit < 128; bit++ {
		v := gfElem{}
		if bit < 64 {
			v.Lo = uint64(1) << uint(bit)
		} else {
			v.Hi = uint64(1) << uint(bit-64)
		}
		values = append(values, v)
	}
	for _, a := range values {
		for _, b := range values {
			check(a, b)
		}
	}
	rng := rand.New(rand.NewSource(20261205))
	for i := 0; i < 100000; i++ {
		check(gfElem{Lo: rng.Uint64(), Hi: rng.Uint64()}, gfElem{Lo: rng.Uint64(), Hi: rng.Uint64()})
	}
}

var exactFastGFSink gfElem

func exactFastPadReference(label ot.Label, index int, branch byte) ot.Label {
	var data ot.LabelData
	h := sha256.New()
	h.Write([]byte("dsvert-iknp-v1"))
	h.Write(label.Bytes(&data))
	var idx [8]byte
	binary.LittleEndian.PutUint64(idx[:], uint64(index))
	h.Write(idx[:])
	h.Write([]byte{branch})
	var result ot.Label
	result.SetBytes(h.Sum(nil)[:16])
	return result
}

func exactFastChiReference(seed [32]byte, i int) gfElem {
	h := sha256.New()
	h.Write(seed[:])
	var idx [8]byte
	binary.LittleEndian.PutUint64(idx[:], uint64(i))
	h.Write(idx[:])
	sum := h.Sum(nil)
	return gfElem{Lo: binary.LittleEndian.Uint64(sum[:8]), Hi: binary.LittleEndian.Uint64(sum[8:16])}
}

func TestExactFastHashTranscripts(t *testing.T) {
	rng := rand.New(rand.NewSource(20261205))
	for i := 0; i < 10000; i++ {
		var seed [32]byte
		rng.Read(seed[:])
		label := ot.Label{D0: rng.Uint64(), D1: rng.Uint64()}
		index, branch := int(rng.Uint64()), byte(rng.Uint32())
		if iknpPad(label, index, branch) != exactFastPadReference(label, index, branch) {
			t.Fatal("OT pad transcript changed")
		}
		if iknpKOSChi(seed, index) != exactFastChiReference(seed, index) {
			t.Fatal("KOS challenge transcript changed")
		}
	}
}

var exactFastLabelSink ot.Label

func BenchmarkExactFastPad(b *testing.B) {
	label := ot.Label{D0: 0xcafefeed, D1: 0x12345678}
	for _, impl := range []struct {
		name string
		pad  func(ot.Label, int, byte) ot.Label
	}{
		{"before", exactFastPadReference}, {"after", iknpPad},
	} {
		b.Run(impl.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				exactFastLabelSink = impl.pad(label, i, byte(i&1))
			}
		})
	}
}

func BenchmarkExactFastChi(b *testing.B) {
	seed := sha256.Sum256([]byte("exact-fast-benchmark"))
	for _, impl := range []struct {
		name string
		chi  func([32]byte, int) gfElem
	}{
		{"before", exactFastChiReference}, {"after", iknpKOSChi},
	} {
		b.Run(impl.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				exactFastGFSink = impl.chi(seed, i)
			}
		})
	}
}

func BenchmarkExactFastKOSField(b *testing.B) {
	rng := rand.New(rand.NewSource(20261205))
	x, y := make([]gfElem, 1024), make([]gfElem, 1024)
	for i := range x {
		x[i] = gfElem{Lo: rng.Uint64(), Hi: rng.Uint64()}
		y[i] = gfElem{Lo: rng.Uint64(), Hi: rng.Uint64()}
	}
	for _, impl := range []struct {
		name string
		mul  func(gfElem, gfElem) gfElem
	}{
		{"before", exactFastGFReference}, {"portable", gfMulPortable}, {"selected", gfMul},
	} {
		b.Run(impl.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				exactFastGFSink = impl.mul(x[i&1023], y[i&1023])
			}
		})
	}
}
