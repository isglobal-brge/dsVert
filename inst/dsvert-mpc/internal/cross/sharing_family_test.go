//go:build dsvert_p5_test

package cross

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"testing"
	"time"
)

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
