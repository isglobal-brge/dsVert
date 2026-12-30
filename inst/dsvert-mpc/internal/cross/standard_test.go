package cross

import (
	"math/big"
	"testing"

	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

func TestPublishedDimensions(t *testing.T) {
	// Powers of two exercise the exact inclusive boundary independently of
	// Lattigo's prime generator. StandardDimension does no primality checking.
	for _, c := range []struct{ bits, n int }{{218, 8192}, {219, 16384}, {438, 16384}, {439, 32768}, {881, 32768}, {882, 0}} {
		q := []uint64{}
		for bits := c.bits; bits > 0; {
			width := min(bits, 60)
			q = append(q, uint64(1)<<width)
			bits -= width
		}
		n, err := StandardDimension(q[:len(q)-1], q[len(q)-1:])
		if n != c.n || (err != nil) != (c.n == 0) {
			t.Fatalf("QP bits=%d: n=%d err=%v", c.bits, n, err)
		}
	}
}

func TestPublishedProfile(t *testing.T) {
	p, err := NewProfile(new(big.Int).Lsh(big.NewInt(1), 110), Layout{Uploads: 3000, Targets: 301, Direct: true})
	require(t, err)
	for _, par := range p.Params {
		require(t, CheckStandard(par))
		n, err := StandardDimension(par.Q(), par.P())
		require(t, err)
		if n != par.N() {
			t.Fatal("profile does not use the smallest listed dimension")
		}
		t.Logf("%v", StandardRecord(par))
	}
	base := p.Params[0]
	for _, xs := range []ring.DistributionParameters{ring.Ternary{H: 64}, ring.Ternary{P: .5}} {
		par, err := bgv.NewParametersFromLiteral(bgv.ParametersLiteral{LogN: 13, Q: base.Q(), Xs: xs, PlaintextModulus: base.PlaintextModulus()})
		require(t, err)
		if CheckStandard(par) == nil {
			t.Fatal("nonstandard secret distribution accepted")
		}
		if _, err = NewOwner(Profile{Params: []bgv.Parameters{par}}, [32]byte{}, "owner"); err == nil {
			t.Fatal("owner accepted nonstandard profile")
		}
	}
	par, err := bgv.NewParametersFromLiteral(bgv.ParametersLiteral{LogN: 13, Q: base.Q(), Xe: ring.DiscreteGaussian{Sigma: 4, Bound: 24}, PlaintextModulus: base.PlaintextModulus()})
	require(t, err)
	if CheckStandard(par) == nil {
		t.Fatal("nonstandard error distribution accepted")
	}
	par, err = bgv.NewParametersFromLiteral(bgv.ParametersLiteral{LogN: 13, LogQ: []int{50, 50, 50, 50}, LogP: []int{50}, PlaintextModulus: base.PlaintextModulus()})
	require(t, err)
	if CheckStandard(par) == nil {
		t.Fatal("auxiliary P omitted from the table check")
	}
}
