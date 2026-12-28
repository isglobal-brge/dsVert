package cross

import (
	"crypto/sha256"
	"math/big"
	"math/bits"
	"testing"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

func require(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestIntegerEncoding(t *testing.T) {
	for _, c := range []struct {
		x    float64
		bits int
		want int64
	}{{1.25, 2, 5}, {-1.25, 1, -3}, {0, 44, 0}, {.5, 0, 1}, {-.5, 0, -1}} {
		got, err := Quantize(c.x, c.bits)
		require(t, err)
		if got.Cmp(big.NewInt(c.want)) != 0 {
			t.Fatal(c, got)
		}
	}
	bound := new(big.Int).Lsh(big.NewInt(1), 110)
	p, err := NewProfile(bound)
	require(t, err)
	if len(p.Params) != 4 {
		t.Fatalf("adaptive lanes: got %d", len(p.Params))
	}
	for _, x := range []*big.Int{new(big.Int), new(big.Int).Set(bound), new(big.Int).Neg(bound), big.NewInt(-12345)} {
		r := make([]uint64, len(p.Params))
		for i, par := range p.Params {
			r[i] = residue(x, par.PlaintextModulus())
		}
		y, err := Reconstruct(p, r, bound)
		require(t, err)
		if x.Cmp(y) != 0 {
			t.Fatal(x, y)
		}
	}
}

func TestScalarDecoderMatchesLibrary(t *testing.T) {
	p, err := NewProfile(big.NewInt(100000))
	require(t, err)
	par := p.Params[0]
	sk := rlwe.NewKeyGenerator(par).GenSecretKeyNew()
	enc := rlwe.NewEncryptor(par, sk)
	dec := rlwe.NewDecryptor(par, sk)
	codec := bgv.NewEncoder(par)
	for _, m := range []uint64{0, 1, 12345, par.PlaintextModulus() - 1} {
		pt := bgv.NewPlaintext(par, par.MaxLevel())
		pt.IsBatched = false
		require(t, codec.Encode([]uint64{m}, pt))
		ct, err := enc.EncryptNew(pt)
		require(t, err)
		decoded := dec.DecryptNew(ct)
		values := make([]uint64, par.N())
		require(t, codec.Decode(decoded, values))
		par.RingQ().INTT(decoded.Value, decoded.Value)
		r := make([]uint64, len(par.Q()))
		for i := range r {
			r[i] = decoded.Value.Coeffs[i][0]
		}
		got, err := DecodeScalar(par, coefficient(par, r), big.NewInt(0), decoded.Scale.Uint64())
		require(t, err)
		if got != values[0] || got != m {
			t.Fatalf("scalar %d, library %d, want %d", got, values[0], m)
		}
	}
}

func TestSeededPackedCrossSum(t *testing.T) {
	bound := big.NewInt(10000000)
	p, err := NewProfile(bound)
	require(t, err)
	context := sha256.Sum256([]byte("synthetic functional fixture"))
	o, err := NewOwner(p, context, "owner")
	require(t, err)
	defer o.Close()
	keys, err := o.Keys(true)
	require(t, err)
	e, err := NewEvaluator(p, context, "owner", keys)
	require(t, err)
	b, err := e.Begin(3)
	require(t, err)
	want := []*big.Int{new(big.Int), new(big.Int), new(big.Int)}
	for block := 0; block < 2; block++ {
		v := make([]*big.Int, 129)
		w := make([][]*big.Int, 3)
		for j := range w {
			w[j] = make([]*big.Int, len(v))
		}
		for i := range v {
			v[i] = big.NewInt(int64((i+block)%23 - 11))
			for j := range w {
				w[j][i] = big.NewInt(int64((i*3+j)%17 - 8))
				want[j].Add(want[j], new(big.Int).Mul(v[i], w[j][i]))
			}
		}
		u, err := o.Encrypt(uint64(block), v)
		require(t, err)
		if _, err = o.Encrypt(uint64(block), v); err == nil {
			t.Fatal("repeated seed accepted")
		}
		require(t, b.Add(u, w))
		if err = b.Add(u, w); err == nil {
			t.Fatal("repeated upload accepted")
		}
	}
	request, left, plan, err := b.Finish()
	require(t, err)
	right, alpha, err := o.Share(request, plan)
	require(t, err)
	bounds := []*big.Int{bound, bound, bound}
	got, err := Open(p, plan, left, right, alpha, bounds)
	require(t, err)
	for i := range got {
		if got[i].Cmp(want[i]) != 0 {
			t.Fatalf("total %d: got %s want %s", i, got[i], want[i])
		}
	}
	width := 0
	for _, q := range p.Params[0].Q() {
		width += bits.Len64(q - 1)
	}
	if len(request.Main[0]) != p.Params[0].N()*width/8 {
		t.Fatal("unexpected packed polynomial bytes")
	}
	if len(left.Main[0]) != 4 {
		t.Fatal("unauthorized coefficient release")
	}
	// Deliberate transport/assembly corruptions, not cryptanalytic tests.
	right.Check[0][0], right.Check[0][1] = right.Check[0][1], right.Check[0][0]
	got, err = Open(p, plan, left, right, alpha, bounds)
	if err == nil || got != nil {
		t.Fatal("changed check lane released totals")
	}
	right.Check[0][0], right.Check[0][1] = right.Check[0][1], right.Check[0][0]
	right.Check[0][3] = new(big.Int).Set(right.Check[0][0])
	got, err = Open(p, plan, left, right, alpha, bounds)
	if err == nil || got != nil {
		t.Fatal("changed probe released totals")
	}
	o.Close()
	if _, _, err = o.Share(request, plan); err == nil {
		t.Fatal("closed owner produced a share")
	}
}
