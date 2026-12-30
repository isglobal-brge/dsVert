package cross

import (
	"crypto/sha256"
	"math/big"
	"testing"
)

func TestDirectCoefficientRelease(t *testing.T) {
	bound := new(big.Int).Lsh(big.NewInt(1), 80)
	p, err := NewProfile(bound, Layout{Uploads: 3000, Targets: 301, Direct: true})
	require(t, err)
	context := sha256.Sum256([]byte("direct coefficient functional fixture"))
	o, err := NewOwner(p, context, "owner")
	require(t, err)
	defer o.Close()
	keys, err := o.Keys(false)
	require(t, err)
	for _, k := range keys {
		if len(k.Packing) != 0 {
			t.Fatal("unexpected packing keys")
		}
	}
	e, err := NewEvaluator(p, context, "owner", keys)
	require(t, err)
	b, err := e.Begin(3)
	require(t, err)
	v := []*big.Int{new(big.Int).Lsh(big.NewInt(-7), 31), new(big.Int).Lsh(big.NewInt(2), 31)}
	w := [][]*big.Int{{big.NewInt(23), big.NewInt(-11)}, {big.NewInt(-3), big.NewInt(8)}, {big.NewInt(0), big.NewInt(0)}}
	u, err := o.Encrypt(0, v)
	require(t, err)
	require(t, b.Add(u, w))
	request, left, plan, err := b.Finish()
	require(t, err)
	if !plan.Direct || len(request.Main) != 0 || len(request.DirectMain) != len(p.Params) {
		t.Fatal("incorrect direct layout")
	}
	right, alpha, err := o.Share(request, plan)
	require(t, err)
	got, err := Open(p, plan, left, right, alpha, []*big.Int{bound, bound, bound})
	require(t, err)
	for i := range got {
		want := new(big.Int).Add(new(big.Int).Mul(v[0], w[i][0]), new(big.Int).Mul(v[1], w[i][1]))
		if got[i].Cmp(want) != 0 {
			t.Fatal("direct total differs", i, got[i], want)
		}
	}
	for l := range p.Params {
		if len(left.Main[l]) != 4 || len(right.Main[l]) != 4 || len(request.DirectMain[l]) != 4 {
			t.Fatal("incorrect authorized target count")
		}
	}
}
