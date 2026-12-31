//go:build dsvert_p5_test

package cross

// Synthetic wrapper around the existing keyed-chain total API. Released
// statistics do not need C1 conversion or a subsequent product by one.
import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"
)

type SyntheticTotals struct {
	p      Profile
	owners []*Owner
	keys   map[string]*Evaluator
	cost   productMeasure
	serial uint64
}

func NewSyntheticTotals(t *testing.T, owners, maxInputs int, bound *big.Int) *SyntheticTotals {
	t.Helper()
	p, e := ChainProfile(bound, ChainWork{Hops: owners - 2, Terms: 1, Blocks: maxInputs})
	fixtureRequire(t, e)
	f := &SyntheticTotals{p: p, keys: map[string]*Evaluator{}}
	context := sha256.Sum256([]byte(t.Name() + "/released-chain"))
	for i := 0; i < owners; i++ {
		name := fmt.Sprint(i)
		o, e := NewOwner(p, context, name)
		fixtureRequire(t, e)
		t.Cleanup(o.Close)
		f.owners = append(f.owners, o)
		k, e := o.Keys(false)
		fixtureRequire(t, e)
		for _, v := range k {
			f.cost.Bytes += int64(len(v.Public))
		}
		f.keys[name], e = NewChainEvaluator(p, context, name, k)
		fixtureRequire(t, e)
	}
	f.cost.Rounds++
	return f
}
func (f *SyntheticTotals) Total(t *testing.T, terms [][][]*big.Int, bound *big.Int) *big.Int {
	t.Helper()
	if len(terms) == 0 {
		t.Fatal("empty total")
	}
	slots := len(terms[0][0])
	count := len(f.owners)
	for _, term := range terms {
		if len(term) != count {
			t.Fatal("total roster")
		}
		for _, v := range term {
			if len(v) != slots {
				t.Fatal("total shape")
			}
		}
	}
	batch, e := NewChainTotals(f.p, f.keys, 1)
	fixtureRequire(t, e)
	for first := 0; first < len(terms)*slots; {
		size := min(f.p.Params[0].N(), len(terms)*slots-first)
		parts := make([][]*big.Int, count)
		for o := range parts {
			parts[o] = make([]*big.Int, size)
			for j := range parts[o] {
				index := first + j
				parts[o][j] = terms[index/slots][o][index%slots]
			}
		}
		u, e := f.owners[0].EncryptSlots(f.serial, parts[0])
		fixtureRequire(t, e)
		f.cost.Uploads++
		wire, e := json.Marshal(u)
		fixtureRequire(t, e)
		f.cost.Bytes += int64(len(wire))
		row, e := f.keys["0"].Slots(u)
		fixtureRequire(t, e)
		for o := 1; o < count-1; o++ {
			row, e = f.owners[o].Forward(row, f.serial, parts[o], f.keys)
			fixtureRequire(t, e)
			packet, e := PackChain(f.p, row, f.owners[o].name, f.serial)
			fixtureRequire(t, e)
			wire, e = json.Marshal(packet)
			fixtureRequire(t, e)
			f.cost.Bytes += int64(len(wire))
		}
		fixtureRequire(t, batch.Add(row, [][]*big.Int{parts[count-1]}))
		f.serial++
		first += size
	}
	requests, left, plan, e := batch.Finish()
	fixtureRequire(t, e)
	shares := map[string]Parts{}
	alphas := map[string][]uint64{}
	for o, name := range plan.Names {
		wire, e := json.Marshal(requests[name])
		fixtureRequire(t, e)
		f.cost.Bytes += int64(len(wire))
		shares[name], alphas[name], e = f.owners[o].ShareChain(requests[name], plan)
		fixtureRequire(t, e)
		wire, e = json.Marshal(struct {
			Share Parts
			Alpha []uint64
		}{shares[name], alphas[name]})
		fixtureRequire(t, e)
		f.cost.Bytes += int64(len(wire))
	}
	wire, e := json.Marshal(left)
	fixtureRequire(t, e)
	f.cost.Bytes += int64(len(wire))
	f.cost.Rounds += count + 1
	values, e := OpenChain(f.p, plan, left, shares, alphas, []*big.Int{bound})
	fixtureRequire(t, e)
	return values[0]
}
func (f *SyntheticTotals) Measurement() map[string]any {
	return map[string]any{"serialized_payload_bytes": f.cost.Bytes, "scheduled_rounds": f.cost.Rounds, "uploads": f.cost.Uploads, "cross_sums": 0, "encoding": "raw public keys plus JSON chain packets and release replies"}
}
