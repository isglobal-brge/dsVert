package mpc

import (
	"crypto/rand"
	"encoding/binary"
	"math/big"
	mr "math/rand"
	"testing"

	"github.com/markkurossi/mpc/ot"
	"golang.org/x/crypto/sha3"
)

func TestFieldKernelsMatchIntegers(t *testing.T) {
	r := mr.New(mr.NewSource(5305))
	for _, width := range []uint{128, 152, 256, 521} {
		prime := new(big.Int).Sub(pow2(width), big.NewInt(1))
		for !prime.ProbablyPrime(32) {
			prime.Sub(prime, big.NewInt(2))
		}
		f, e := NewField(prime.String())
		if e != nil {
			t.Fatal(e)
		}
		for j := 0; j < 1000; j++ {
			a := new(big.Int).Rand(r, new(big.Int).Lsh(prime, 2))
			b := new(big.Int).Rand(r, new(big.Int).Lsh(prime, 2))
			if j%2 == 0 {
				a.Neg(a)
			}
			for _, p := range [][2]*big.Int{{f.add(a, b), new(big.Int).Add(a, b)}, {f.sub(a, b), new(big.Int).Sub(a, b)}, {f.mul(a, b), new(big.Int).Mul(a, b)}} {
				if p[0].Cmp(p[1].Mod(p[1], prime)) != 0 {
					t.Fatal("field kernel differs")
				}
			}
		}
	}
}
func TestMASCOTPRFStreamUnchanged(t *testing.T) {
	for _, decimal := range []string{"257", new(big.Int).Sub(pow2(128), big.NewInt(159)).String(), testPrime} {
		f, e := NewField(decimal)
		if e != nil {
			t.Fatal(e)
		}
		m := &mascot{s: &Session{field: f}}
		for counter := uint64(0); counter < 1000; counter++ {
			seed := ot.Label{D0: counter + 13, D1: counter * 17}
			var data ot.LabelData
			var number [8]byte
			binary.BigEndian.PutUint64(number[:], counter)
			h := sha3.NewShake256()
			h.Write([]byte("dsVert MASCOT field PRF v1"))
			h.Write(seed.Bytes(&data))
			h.Write(number[:])
			want, e := rand.Int(h, f.prime)
			if e != nil {
				t.Fatal(e)
			}
			if m.prf(seed, counter).Cmp(want) != 0 {
				t.Fatal("MASCOT PRF bytes or rejection sampling changed")
			}
		}
	}
}
func TestWeightedFieldSumUnchanged(t *testing.T) {
	f, _ := NewField(testPrime)
	r := mr.New(mr.NewSource(5305))
	for j := 0; j < 30; j++ {
		sum, wide := new(big.Int), new(big.Int)
		for i := 0; i < f.prime.BitLen(); i++ {
			v := new(big.Int).Rand(r, f.prime)
			shifted := new(big.Int).Lsh(v, uint(i))
			sum = f.add(sum, f.normalize(shifted))
			wide.Add(wide, shifted)
		}
		if sum.Cmp(f.normalize(wide)) != 0 {
			t.Fatal("weighted sum differs")
		}
	}
}

func TestCOPECorrelationStreamUnchanged(t *testing.T) {
	for _, width := range []uint{128, 152, 408} {
		prime := new(big.Int).Sub(pow2(width), big.NewInt(1))
		for !prime.ProbablyPrime(32) {
			prime.Sub(prime, big.NewInt(2))
		}
		f, err := NewField(prime.String())
		if err != nil {
			t.Fatal(err)
		}
		m, scalar := &mascot{s: &Session{field: f}}, &mascot{s: &Session{field: f}}
		defer m.clearPRF()
		defer scalar.clearPRF()
		b := &mascotBase{counter: 7, copeSend: make([][2]ot.Label, int(width))}
		for i := range b.copeSend {
			b.copeSend[i] = [2]ot.Label{{D0: uint64(i + 1), D1: uint64(i + 9)}, {D0: uint64(i + 1001), D1: uint64(i + 1900)}}
		}
		x := []*big.Int{big.NewInt(1), new(big.Int).Sub(prime, big.NewInt(3)), new(big.Int).Quo(prime, big.NewInt(3))}
		data, weighted, err := m.copeCorrelation(b, x)
		if err != nil {
			t.Fatal(err)
		}
		if b.counter != 10 {
			t.Fatal("COPE counter order changed")
		}
		for h := range x {
			sum := new(big.Int)
			for i := range b.copeSend {
				a, z := scalar.prf(b.copeSend[i][0], uint64(h+7)), scalar.prf(b.copeSend[i][1], uint64(h+7))
				want := f.add(f.sub(a, z), x[h])
				got, e := f.Decode(data[(h*int(width)+i)*f.width : (h*int(width)+i+1)*f.width])
				if e != nil || got.Cmp(want) != 0 {
					t.Fatal("COPE correlation stream changed")
				}
				sum.Add(sum, new(big.Int).Lsh(a, uint(i)))
			}
			if weighted[h].Cmp(f.normalize(sum)) != 0 {
				t.Fatal("COPE weighted mask changed")
			}
		}
	}
}

func TestMASCOTFourPRFStreamUnchanged(t *testing.T) {
	for _, decimal := range []string{"257", new(big.Int).Sub(pow2(128), big.NewInt(159)).String(), testPrime, new(big.Int).Sub(pow2(521), big.NewInt(1)).String()} {
		f, e := NewField(decimal)
		if e != nil {
			t.Fatal(e)
		}
		m := &mascot{s: &Session{field: f}}
		for counter := uint64(0); counter < 1000; counter++ {
			var seeds [4]ot.Label
			for i := range seeds {
				seeds[i] = ot.Label{D0: counter + uint64(i), D1: counter*17 + uint64(i)}
			}
			got := m.prf4(seeds, counter)
			for i, seed := range seeds {
				if got[i].Cmp(m.prf(seed, counter)) != 0 {
					t.Fatal("parallel SHAKE stream differs")
				}
			}
		}
	}
}

func TestMASCOTVectorEncodingUnchanged(t *testing.T) {
	f, err := NewField(testPrime)
	if err != nil {
		t.Fatal(err)
	}
	m := &mascot{s: &Session{field: f}}
	values := []*big.Int{new(big.Int), big.NewInt(1), new(big.Int).Sub(f.prime, big.NewInt(1))}
	want := m.encode(values)
	got := make([]byte, len(want))
	for i, v := range values {
		m.encodeInto(v, got[i*f.width:(i+1)*f.width])
	}
	if string(got) != string(want) {
		t.Fatal("vector encoding differs")
	}
	if err := m.validateVector(got, len(values)); err != nil {
		t.Fatal(err)
	}
	// Both decoders retain the exact canonical-residue contract.
	bad := append([]byte{}, got...)
	f.prime.FillBytes(bad[f.width : 2*f.width])
	if _, e := m.decode(bad, len(values)); e == nil {
		t.Fatal("reference accepted noncanonical residue")
	}
	if e := m.validateVector(bad, len(values)); e == nil {
		t.Fatal("stream accepted noncanonical residue")
	}
	if e := m.validateVector(got[:len(got)-1], len(values)); e == nil {
		t.Fatal("stream accepted wrong vector width")
	}
}
