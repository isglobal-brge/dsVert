package cross

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/multiparty"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

type sharingFixture struct {
	p       Profile
	owners  []*Owner
	keys    map[string]*Evaluator
	cost    productMeasure
	serial  int
	uploads map[string][]Upload
}

func newSharingFixture(t *testing.T, count, terms int, bound *big.Int) *sharingFixture {
	t.Helper()
	p, err := SharingProfile(bound, ChainWork{Hops: count - 2, Terms: terms, Blocks: 1})
	require(t, err)
	f := &sharingFixture{uploads: map[string][]Upload{}, p: p, owners: make([]*Owner, count), keys: map[string]*Evaluator{}}
	context := sha256.Sum256([]byte(t.Name()))
	for i := range f.owners {
		name := fmt.Sprint(i)
		f.owners[i], err = NewOwner(p, context, name)
		require(t, err)
		t.Cleanup(f.owners[i].Close)
		k, e := f.owners[i].Keys(false)
		require(t, e)
		for _, lane := range k {
			f.cost.Bytes += int64(len(lane.Public))
		}
		f.keys[name], err = NewEvaluator(p, context, name, k)
		require(t, err)
	}
	f.cost.Rounds++
	return f
}

// Each term has one clear factor per owner, already in the cluster/event slot
// layout. The last owner's masks/coefficients multiply in before conversion.
func (f *sharingFixture) convert(t *testing.T, terms [][][]*big.Int) ([]LaneShare, []uint64) {
	t.Helper()
	var sum *KeyedRow
	for _, term := range terms {
		u, err := f.owners[0].EncryptSlots(f.owners[0].chainInput, term[0])
		require(t, err)
		f.cost.Uploads++
		for _, data := range append(append([][]byte{}, u.Main...), u.Check...) {
			f.cost.Bytes += int64(len(data))
		}
		row, err := f.keys["0"].Slots(u)
		require(t, err)
		for i := 1; i < len(f.owners)-1; i++ {
			row, err = f.owners[i].Forward(row, f.owners[i].chainForward, term[i], f.keys)
			require(t, err)
			for _, cts := range [][]*rlwe.Ciphertext{row.Main, row.Check} {
				for _, ct := range cts {
					f.cost.Bytes += int64(ct.BinarySize())
				}
			}
		}
		for lane, par := range f.p.Params {
			pt := bgv.NewPlaintext(par, row.Main[lane].Level())
			v := make([]uint64, len(term[len(term)-1]))
			for j, x := range term[len(term)-1] {
				v[j] = residue(x, par.PlaintextModulus())
			}
			require(t, bgv.NewEncoder(par).Encode(v, pt))
			for check := 0; check < 2; check++ {
				ct := row.Main[lane]
				if check == 1 {
					ct = row.Check[lane]
				}
				prod, err := chainMultiply(par, ct, pt)
				require(t, err)
				if check == 0 {
					row.Main[lane] = prod
				} else {
					row.Check[lane] = prod
				}
			}
		}
		if sum == nil {
			sum = row
		} else {
			for lane, par := range f.p.Params {
				rq := par.RingQ().AtLevel(row.Main[lane].Level())
				for i := range row.Main[lane].Value {
					rq.Add(sum.Main[lane].Value[i], row.Main[lane].Value[i], sum.Main[lane].Value[i])
					rq.Add(sum.Check[lane].Value[i], row.Check[lane].Value[i], sum.Check[lane].Value[i])
				}
			}
		}
	}
	plan := ShareSlotsPlan{ID: fmt.Sprint("vector/", f.serial), Names: sum.Names, Level: sum.Main[0].Level()}
	f.serial++
	for i := range terms[0][0] {
		plan.Targets = append(plan.Targets, i)
	}
	alpha := make([]uint64, len(f.p.Params))
	for lane, par := range f.p.Params {
		radii, err := chainBudget(par, *f.p.Chain)
		require(t, err)
		plan.Radius = append(plan.Radius, radii[len(f.owners)-2])
		plan.Scale = append(plan.Scale, sum.Main[lane].Scale.Uint64())
		alpha[lane] = 1
		for _, o := range f.owners[:len(f.owners)-1] {
			alpha[lane] = mulMod(alpha[lane], o.alpha[lane], par.PlaintextModulus())
		}
	}
	c, requests, err := NewSlotConversion(f.p, sum, f.keys, plan)
	require(t, err)
	shares := make([]LaneShare, len(f.owners))
	replies := map[string]SlotShareReply{}
	for i, o := range f.owners[:len(f.owners)-1] {
		request := requests[o.name]
		shares[i], replies[o.name], err = o.ShareSlots(plan, request)
		require(t, err)
		for _, cts := range [][]*rlwe.Ciphertext{request.main, request.twin} {
			for _, ct := range cts {
				f.cost.Bytes += int64(ct.Value[1].BinarySize())
			}
		}
		for _, ss := range [][]multiparty.KeySwitchShare{replies[o.name].main, replies[o.name].twin} {
			for _, s := range ss {
				f.cost.Bytes += int64(s.BinarySize())
			}
		}
	}
	shares[len(shares)-1], err = c.Finish(replies)
	require(t, err)
	for i := range shares {
		t.Cleanup(shares[i].Close)
	}
	f.cost.Rounds += len(f.owners) + 1
	return shares, alpha
}
func TestSharedChainProducts(t *testing.T) {
	for _, count := range []int{2, 3} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			f := newSharingFixture(t, count, 2, big.NewInt(1000000000))
			terms := make([][][]*big.Int, 2)
			for j := range terms {
				terms[j] = make([][]*big.Int, count)
				for i := range terms[j] {
					terms[j][i] = integerVector([]int64{int64(i + j + 1), -2, 3})
				}
			}
			s, a := f.convert(t, terms)
			got, cost := sharedProduct(t, f.p, f.owners, f.keys, f.uploads, s, s, a, big.NewInt(1000000000), "score", "sandwich")
			want := new(big.Int)
			for c := 0; c < 3; c++ {
				u := new(big.Int)
				for _, term := range terms {
					prod := big.NewInt(1)
					for _, part := range term {
						prod.Mul(prod, part[c])
					}
					u.Add(u, prod)
				}
				want.Add(want, new(big.Int).Mul(u, u))
			}
			if got.Cmp(want) != 0 {
				t.Fatal("released product differs")
			}
			f.cost.add(cost)
			t.Logf("C1-C5 owners=%d bytes=%d rounds=%d", count, f.cost.Bytes, f.cost.Rounds)
		})
	}
}

type familyVector struct {
	Name  string
	Terms [][][]string
}
type familyPair struct{ Name, Left, Right, Bound string }
type familyRequest struct {
	Owners   int
	Bound    string
	Vectors  []familyVector
	Products []familyPair
}

// File input/output is permitted only for this synthetic, opt-in test process.
func TestChainFamiliesFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_CHAIN_INPUT")
	if path == "" {
		t.Skip("explicit synthetic family fixture")
	}
	data, err := os.ReadFile(path)
	require(t, err)
	var request familyRequest
	require(t, json.Unmarshal(data, &request))
	if request.Owners < 2 || request.Owners > 3 {
		t.Fatal("fixture roster")
	}
	bound, ok := new(big.Int).SetString(request.Bound, 10)
	if !ok {
		t.Fatal("bound")
	}
	terms := 1
	for _, v := range request.Vectors {
		terms = max(terms, len(v.Terms))
	}
	start := time.Now()
	f := newSharingFixture(t, request.Owners, terms, bound)
	vectors := map[string][]LaneShare{}
	alphas := map[string][]uint64{}
	for _, v := range request.Vectors {
		decoded := make([][][]*big.Int, len(v.Terms))
		for i, term := range v.Terms {
			decoded[i] = make([][]*big.Int, len(term))
			for j, part := range term {
				decoded[i][j] = make([]*big.Int, len(part))
				for k, s := range part {
					decoded[i][j][k], ok = new(big.Int).SetString(s, 10)
					if !ok {
						t.Fatal("integer factor")
					}
				}
			}
		}
		vectors[v.Name], alphas[v.Name] = f.convert(t, decoded)
	}
	totals := map[string]string{}
	for _, pair := range request.Products {
		b, ok := new(big.Int).SetString(pair.Bound, 10)
		if !ok {
			t.Fatal("product bound")
		}
		value, cost := sharedProduct(t, f.p, f.owners, f.keys, f.uploads, vectors[pair.Left], vectors[pair.Right], alphas[pair.Left], b, pair.Left, pair.Name)
		totals[pair.Name] = value.String()
		f.cost.add(cost)
	}
	output := map[string]any{"totals": totals, "owners": request.Owners, "measurement": f.cost, "wall_seconds": time.Since(start).Seconds(), "lanes": len(f.p.Params), "ring_n": f.p.Params[0].N(), "scope": "native synthetic C1-C5 kernels including key setup; no DSI or fit certificate", "production_release": false}
	encoded, err := json.Marshal(output)
	require(t, err)
	require(t, os.WriteFile(os.Getenv("DSVERT_P5_CHAIN_OUTPUT"), encoded, 0600))
}
