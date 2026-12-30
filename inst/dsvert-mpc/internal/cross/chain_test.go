package cross

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"testing"

	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

// Synthetic algebra/encoding oracle. Only this test combines secrets; the
// worker must implement the specified coefficient-only client release.
func TestSeparateKeyForwardArithmetic(t *testing.T) {
	for _, count := range []int{2, 3, 5, 10} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			p, err := ChainProfile(big.NewInt(1000000000), ChainWork{Hops: count - 2, Terms: 1, Blocks: 1})
			require(t, err)
			context := sha256.Sum256([]byte(fmt.Sprint("chain functional/", count)))
			owners := make([]*Owner, count)
			keys := map[string]*Evaluator{}
			for i := range owners {
				name := fmt.Sprint(i)
				owners[i], err = NewOwner(p, context, name)
				require(t, err)
				defer owners[i].Close()
				k, err := owners[i].Keys(false)
				require(t, err)
				keys[name], err = NewChainEvaluator(p, context, name, k)
				require(t, err)
				for _, lane := range keys[name].lanes {
					if lane.eval != nil || lane.codec != nil || lane.packing != nil {
						t.Fatal("chain key retains coefficient-product workspaces")
					}
				}
			}
			values := make([][]*big.Int, count)
			for j := range values {
				values[j] = make([]*big.Int, 17)
				for i := range values[j] {
					values[j][i] = big.NewInt(int64((i+j)%7 - 3))
				}
			}
			u, err := owners[0].EncryptSlots(0, values[0])
			require(t, err)
			row, err := keys["0"].Slots(u)
			require(t, err)
			probe := func(row *KeyedRow) {
				batch, err := NewChainTotals(p, keys, 0)
				require(t, err)
				require(t, batch.Add(row, nil))
				requests, left, plan, err := batch.Finish()
				require(t, err)
				shares := map[string]Parts{}
				alphas := map[string][]uint64{}
				for i, name := range row.Names {
					shares[name], alphas[name], err = owners[i].ShareChain(requests[name], plan)
					require(t, err)
				}
				got, err := OpenChain(p, plan, left, shares, alphas, nil)
				require(t, err)
				if len(got) != 0 {
					t.Fatal("probe returned statistics")
				}
			}
			for j := 1; j < count-1; j++ {
				probe(row)
				row, err = owners[j].Forward(row, 0, values[j], keys)
				require(t, err)
				packet, err := PackChain(p, row, owners[j].name, 0)
				require(t, err)
				row, err = UnpackChain(p, context, packet)
				require(t, err)
			}

			totals, err := NewChainTotals(p, keys, 2)
			require(t, err)
			weights := [][]*big.Int{values[count-1], values[0]}
			require(t, totals.Add(row, weights))
			requests, left, plan, err := totals.Finish()
			require(t, err)
			shares := map[string]Parts{}
			alphas := map[string][]uint64{}
			for i, name := range row.Names {
				shares[name], alphas[name], err = owners[i].ShareChain(requests[name], plan)
				require(t, err)
			}
			gotTotals, err := OpenChain(p, plan, left, shares, alphas, []*big.Int{big.NewInt(1000000000), big.NewInt(1000000000)})
			require(t, err)
			for j := range gotTotals {
				want := new(big.Int)
				for i := 0; i < 17; i++ {
					v := new(big.Int).Set(weights[j][i])
					for k := 0; k < count-1; k++ {
						v.Mul(v, values[k][i])
					}
					want.Add(want, v)
				}
				if gotTotals[j].Cmp(want) != 0 {
					t.Fatal("chain total", gotTotals[j], want)
				}
			}
			require(t, chainShape(p, row))
			if len(row.Names) != count-1 || row.Main[0].Level() != p.Params[0].MaxLevel()-(count-2) {
				t.Fatal("wrong key parts or level")
			}
			for lane, par := range p.Params {
				for check := 0; check < 2; check++ {
					ct := row.Main[lane]
					if check == 1 {
						ct = row.Check[lane]
					}
					pt := bgv.NewPlaintext(par, ct.Level())
					*pt.MetaData = *ct.MetaData
					pt.Value = *ct.Value[0].CopyNew()
					rq := par.RingQ().AtLevel(ct.Level())
					tmp := rq.NewPoly()
					alpha := uint64(1)
					for j := range row.Names {
						rq.MulCoeffsMontgomery(ct.Value[j+1], owners[j].secret[lane].Value.Q, tmp)
						rq.Add(pt.Value, tmp, pt.Value)
						alpha = mulMod(alpha, owners[j].alpha[lane], par.PlaintextModulus())
					}
					got := make([]uint64, par.N())
					require(t, bgv.NewEncoder(par).Decode(pt, got))
					for i := range got {
						want := big.NewInt(0)
						if i < 17 {
							want.SetInt64(1)
							for j := 0; j < count-1; j++ {
								want.Mul(want, values[j][i])
							}
						}
						v := residue(want, par.PlaintextModulus())
						if check == 1 {
							v = mulMod(v, alpha, par.PlaintextModulus())
						}
						if got[i] != v {
							t.Fatalf("lane=%d check=%d row=%d got=%d want=%d", lane, check, i, got[i], v)
						}
					}
				}
			}
		})
	}
}

func TestChainLinearCombination(t *testing.T) {
	bound := big.NewInt(1000000)
	p, err := ChainProfile(bound, ChainWork{Hops: 1, Terms: 2, Blocks: 1})
	require(t, err)
	context := sha256.Sum256([]byte("linear row functional fixture"))
	owners := map[string]*Owner{}
	keys := map[string]*Evaluator{}
	for _, name := range []string{"A", "B"} {
		o, err := NewOwner(p, context, name)
		require(t, err)
		owners[name] = o
		t.Cleanup(o.Close)
		k, err := o.Keys(false)
		require(t, err)
		keys[name], err = NewChainEvaluator(p, context, name, k)
		require(t, err)
	}
	rows := []*KeyedRow{}
	weights := [][]*big.Int{}
	want := new(big.Int)
	for term := 0; term < 2; term++ {
		v, w := []*big.Int{}, []*big.Int{}
		for i := 0; i < 17; i++ {
			v = append(v, big.NewInt(int64(i%5-2)))
			w = append(w, big.NewInt(int64((i+term)%7-3)))
			want.Add(want, new(big.Int).Mul(v[i], w[i]))
		}
		upload, err := owners["B"].EncryptSlots(uint64(term), v)
		require(t, err)
		row, err := keys["B"].Slots(upload)
		require(t, err)
		rows = append(rows, row)
		weights = append(weights, w)
	}
	row, err := owners["A"].ForwardTerms(rows, 0, weights, keys)
	require(t, err)
	batch, err := NewChainTotals(p, keys, 1)
	require(t, err)
	ones := make([]*big.Int, 17)
	for i := range ones {
		ones[i] = big.NewInt(1)
	}
	require(t, batch.Add(row, [][]*big.Int{ones}))
	requests, left, plan, err := batch.Finish()
	require(t, err)
	shares := map[string]Parts{}
	alphas := map[string][]uint64{}
	for name, owner := range owners {
		shares[name], alphas[name], err = owner.ShareChain(requests[name], plan)
		require(t, err)
	}
	got, err := OpenChain(p, plan, left, shares, alphas, []*big.Int{bound})
	require(t, err)
	if got[0].Cmp(want) != 0 {
		t.Fatal("linear combination differs from integer oracle")
	}
}
