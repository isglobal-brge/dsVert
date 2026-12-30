package cross

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"testing"
	"time"
)

func TestStridedReplies(t *testing.T) {
	for _, stride := range []int{2, 4, 8, 64, 8192} {
		t.Run(fmt.Sprint(stride), func(t *testing.T) {
			p, err := NewProfile(big.NewInt(100000000), Layout{Uploads: 3000, Targets: 301, Packing: stride, Direct: true})
			require(t, err)
			context := sha256.Sum256([]byte(fmt.Sprint("stride/", stride)))
			o, err := NewOwner(p, context, "owner")
			require(t, err)
			defer o.Close()
			keys, err := o.Keys(false)
			require(t, err)
			e, err := NewEvaluator(p, context, "owner", keys)
			require(t, err)
			outputs := min(9, stride+1)
			b, err := e.BeginPacked(outputs, stride)
			require(t, err)
			want := make([]*big.Int, outputs)
			bounds := make([]*big.Int, outputs)
			for i := range want {
				want[i] = new(big.Int)
				bounds[i] = big.NewInt(100000000)
			}
			for block := 0; block < 2; block++ {
				v := make([]*big.Int, p.Params[0].N()/stride-block%2)
				if len(v) == 0 {
					v = make([]*big.Int, 1)
				}
				w := make([][]*big.Int, outputs)
				for i := range w {
					w[i] = make([]*big.Int, len(v))
				}
				for i := range v {
					v[i] = big.NewInt(int64((i+block)%23 - 11))
					for j := range w {
						w[j][i] = big.NewInt(int64((i+j)%13 - 6))
						want[j].Add(want[j], new(big.Int).Mul(v[i], w[j][i]))
					}
				}
				u, err := o.EncryptPacked(uint64(block), v, stride)
				require(t, err)
				require(t, b.Add(u, w))
			}
			for _, lane := range b.acc {
				for _, check := range lane {
					if len(check) != (outputs+stride-1)/stride+1 {
						t.Fatal("unpacked resident accumulators")
					}
				}
			}
			request, left, plan, err := b.Finish()
			require(t, err)
			if len(request.DirectMain[0]) != (outputs+stride-1)/stride+1 {
				t.Fatal("reply not packed")
			}
			right, alpha, err := o.Share(request, plan)
			require(t, err)
			got, err := Open(p, plan, left, right, alpha, bounds)
			require(t, err)
			for i := range got {
				if got[i].Cmp(want[i]) != 0 {
					t.Fatal(i, got[i], want[i])
				}
			}
			// A damaged probe must withhold every total, including the packed ones.
			right.Check[0][outputs] = new(big.Int).Add(right.Check[0][outputs], new(big.Int).Rsh(p.Params[0].RingQ().ModulusAtLevel[p.Params[0].MaxLevel()], 2))
			if got, err = Open(p, plan, left, right, alpha, bounds); err == nil || got != nil {
				t.Fatal("damaged probe released totals")
			}
		})
	}
}

// A reproducible one-lane cost fixture. It counts actual serialized polynomials,
// including public and Galois keys, both lanes, and the separate full probe.
func TestPackingCost(t *testing.T) {
	for _, outputs := range []int{6, 60, 200} {
		for _, stride := range []int{0, 1, 2, 4, 8} {
			start := time.Now()
			p, err := NewProfile(big.NewInt(100000000), Layout{Uploads: 3000, Targets: 301, Packing: stride, Direct: stride > 0})
			require(t, err)
			context := sha256.Sum256([]byte(fmt.Sprint("cost/", outputs, "/", stride)))
			o, err := NewOwner(p, context, "owner")
			require(t, err)
			keys, err := o.Keys(stride == 0)
			require(t, err)
			e, err := NewEvaluator(p, context, "owner", keys)
			require(t, err)
			b, err := e.BeginPacked(outputs, max(1, stride))
			require(t, err)
			keyBytes := 0
			for _, k := range keys {
				keyBytes += len(k.Public)
				for _, polys := range k.Packing {
					for _, poly := range polys {
						keyBytes += len(poly)
					}
				}
			}
			inputBytes := 0
			capacity := 8192 / max(1, stride)
			for at := 0; at < 1000*3; at += capacity {
				length := min(capacity, 3000-at)
				v := make([]*big.Int, length)
				w := make([][]*big.Int, outputs)
				for i := range v {
					v[i] = big.NewInt(1)
				}
				for i := range w {
					w[i] = v
				}
				u, err := o.EncryptPacked(uint64(at), v, max(1, stride))
				require(t, err)
				for _, poly := range u.Main {
					inputBytes += 2 * len(poly)
				}
				require(t, b.Add(u, w))
			}
			request, left, plan, err := b.Finish()
			require(t, err)
			right, alpha, err := o.Share(request, plan)
			require(t, err)
			bounds := make([]*big.Int, outputs)
			for i := range bounds {
				bounds[i] = big.NewInt(100000000)
			}
			got, err := Open(p, plan, left, right, alpha, bounds)
			require(t, err)
			for _, v := range got {
				if v.Int64() != 3000 {
					t.Fatal(v)
				}
			}
			replyBytes := 0
			for _, poly := range request.Main {
				replyBytes += 2 * len(poly)
			}
			for _, polys := range request.DirectMain {
				for _, poly := range polys {
					replyBytes += 2 * len(poly)
				}
			}
			t.Logf("outputs=%d stride=%d keys=%d inputs=%d replies=%d seconds=%.3f", outputs, stride, keyBytes, inputBytes, replyBytes, time.Since(start).Seconds())
			o.Close()
		}
	}
}
