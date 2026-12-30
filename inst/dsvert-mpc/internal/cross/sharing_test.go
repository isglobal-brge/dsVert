package cross

import (
	"crypto/sha256"
	"fmt"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/multiparty"
	"math/big"
	"testing"
	"time"
)

func TestChainEncryptionToShares(t *testing.T) {
	for _, count := range []int{2, 3} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			start := time.Now()
			p, err := SharingProfile(big.NewInt(1000000000), ChainWork{Hops: count - 2, Terms: 1, Blocks: 1})
			require(t, err)
			context := sha256.Sum256([]byte(t.Name()))
			owners := make([]*Owner, count-1)
			keys := map[string]*Evaluator{}
			for i := range owners {
				name := fmt.Sprint(i)
				owners[i], err = NewOwner(p, context, name)
				require(t, err)
				defer owners[i].Close()
				k, e := owners[i].Keys(false)
				require(t, e)
				keys[name], err = NewChainEvaluator(p, context, name, k)
				require(t, err)
			}
			v := integerVector([]int64{-5, 3, 7, 0, -1, 2})
			u, err := owners[0].EncryptSlots(0, v)
			require(t, err)
			row, err := keys["0"].Slots(u)
			require(t, err)
			if count == 3 {
				row, err = owners[1].Forward(row, 0, integerVector([]int64{2, -1, 4, 3, 2, 2}), keys)
				require(t, err)
			}
			plan := ShareSlotsPlan{ID: "cluster-score", Names: row.Names, Targets: []int{0, 2, 4}, Level: row.Main[0].Level()}
			for lane, par := range p.Params {
				radii, e := chainBudget(par, *p.Chain)
				require(t, e)
				plan.Radius = append(plan.Radius, radii[count-2])
				plan.Scale = append(plan.Scale, row.Main[lane].Scale.Uint64())
			}
			convert, requests, err := NewSlotConversion(p, row, keys, plan)
			require(t, err)
			shares := make([]LaneShare, count)
			replies := map[string]SlotShareReply{}
			bytes := 0
			for i, o := range owners {
				r := requests[o.name]
				for _, cts := range [][]*rlwe.Ciphertext{r.main, r.twin} {
					for _, ct := range cts {
						bytes += ct.Value[1].BinarySize()
					}
				}
				shares[i], replies[o.name], err = o.ShareSlots(plan, r)
				require(t, err)
				defer shares[i].Close()
				for _, ss := range [][]multiparty.KeySwitchShare{replies[o.name].main, replies[o.name].twin} {
					for _, s := range ss {
						bytes += s.BinarySize()
					}
				}
			}
			shares[count-1], err = convert.Finish(replies)
			require(t, err)
			defer shares[count-1].Close()
			for lane, par := range p.Params {
				for j, target := range plan.Targets {
					main, twin, alpha := uint64(0), uint64(0), uint64(1)
					for i, s := range shares {
						main = (main + s.main[lane][j]) % par.PlaintextModulus()
						twin = (twin + s.twin[lane][j]) % par.PlaintextModulus()
						if i < len(owners) {
							alpha = mulMod(alpha, owners[i].alpha[lane], par.PlaintextModulus())
						}
					}
					want := new(big.Int).Set(v[target])
					if count == 3 {
						want.Mul(want, big.NewInt([]int64{2, -1, 4, 3, 2, 2}[target]))
					}
					if main != residue(want, par.PlaintextModulus()) || twin != mulMod(alpha, main, par.PlaintextModulus()) {
						t.Fatal("main or twin sharing identity differs")
					}
				}
			}
			if _, _, err = owners[0].ShareSlots(plan, requests["0"]); err == nil {
				t.Fatal("repeated conversion accepted")
			}
			if _, err = convert.Finish(replies); err == nil {
				t.Fatal("repeated finalization accepted")
			}
			t.Logf("C1 owners=%d values=%d lanes=%d N=%d raw_peer_bytes=%d wall_seconds=%.6f", count, len(plan.Targets), len(p.Params), p.Params[0].N(), bytes, time.Since(start).Seconds())
		})
	}
}
