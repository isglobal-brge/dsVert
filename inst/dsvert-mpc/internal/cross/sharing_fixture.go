//go:build dsvert_p5_test

package cross

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"testing"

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
	fixtureRequire(t, err)
	f := &sharingFixture{uploads: map[string][]Upload{}, p: p, owners: make([]*Owner, count), keys: map[string]*Evaluator{}}
	context := sha256.Sum256([]byte(t.Name()))
	for i := range f.owners {
		name := fmt.Sprint(i)
		f.owners[i], err = NewOwner(p, context, name)
		fixtureRequire(t, err)
		t.Cleanup(f.owners[i].Close)
		k, e := f.owners[i].Keys(false)
		fixtureRequire(t, e)
		for _, lane := range k {
			f.cost.Bytes += int64(len(lane.Public))
		}
		f.keys[name], err = NewEvaluator(p, context, name, k)
		fixtureRequire(t, err)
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
		fixtureRequire(t, err)
		f.cost.Uploads++
		for _, data := range append(append([][]byte{}, u.Main...), u.Check...) {
			f.cost.Bytes += int64(len(data))
		}
		row, err := f.keys["0"].Slots(u)
		fixtureRequire(t, err)
		for i := 1; i < len(f.owners)-1; i++ {
			row, err = f.owners[i].Forward(row, f.owners[i].chainForward, term[i], f.keys)
			fixtureRequire(t, err)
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
			fixtureRequire(t, bgv.NewEncoder(par).Encode(v, pt))
			for check := 0; check < 2; check++ {
				ct := row.Main[lane]
				if check == 1 {
					ct = row.Check[lane]
				}
				prod, err := chainMultiply(par, ct, pt)
				fixtureRequire(t, err)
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
		fixtureRequire(t, err)
		plan.Radius = append(plan.Radius, radii[len(f.owners)-2])
		plan.Scale = append(plan.Scale, sum.Main[lane].Scale.Uint64())
		alpha[lane] = 1
		for _, o := range f.owners[:len(f.owners)-1] {
			alpha[lane] = mulMod(alpha[lane], o.alpha[lane], par.PlaintextModulus())
		}
	}
	c, requests, err := NewSlotConversion(f.p, sum, f.keys, plan)
	fixtureRequire(t, err)
	shares := make([]LaneShare, len(f.owners))
	replies := map[string]SlotShareReply{}
	for i, o := range f.owners[:len(f.owners)-1] {
		request := requests[o.name]
		shares[i], replies[o.name], err = o.ShareSlots(plan, request)
		fixtureRequire(t, err)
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
	fixtureRequire(t, err)
	for i := range shares {
		t.Cleanup(shares[i].Close)
	}
	f.cost.Rounds += len(f.owners) + 1
	return shares, alpha
}

// SyntheticShares is compiled only with the explicit phase-5 test tag.
// It co-locates synthetic owner states and must never be linked into a worker.
type SyntheticShares = sharingFixture

func NewSyntheticShares(t *testing.T, owners, terms int, bound *big.Int) *SyntheticShares {
	return newSharingFixture(t, owners, terms, bound)
}
func (f *sharingFixture) Convert(t *testing.T, terms [][][]*big.Int) ([]LaneShare, []uint64) {
	t.Helper()
	if len(terms) == 0 || len(terms[0]) != len(f.owners) || len(terms[0][0]) == 0 {
		t.Fatal("empty synthetic conversion")
	}
	slots := len(terms[0][0])
	for _, term := range terms {
		if len(term) != len(f.owners) {
			t.Fatal("conversion roster")
		}
		for _, part := range term {
			if len(part) != slots {
				t.Fatal("conversion layout")
			}
		}
	}
	// Pack independent summands in slots. After C1, each owner sums only its
	// own main/twin shares modulo each lane. This is local linear arithmetic;
	// no row, intermediate sum or additional total is opened.
	out := make([]LaneShare, len(f.owners))
	for i := range out {
		for range f.p.Params {
			out[i].main = append(out[i].main, make([]uint64, slots))
			out[i].twin = append(out[i].twin, make([]uint64, slots))
		}
		t.Cleanup(out[i].Close)
	}
	var alpha []uint64
	for first := 0; first < len(terms)*slots; {
		size := min(f.p.Params[0].N(), len(terms)*slots-first)
		packed := make([][]*big.Int, len(f.owners))
		for owner := range packed {
			packed[owner] = make([]*big.Int, size)
			for j := range packed[owner] {
				index := first + j
				packed[owner][j] = terms[index/slots][owner][index%slots]
			}
		}
		var shared []LaneShare
		shared, alpha = f.convert(t, [][][]*big.Int{packed})
		for owner := range shared {
			for lane, par := range f.p.Params {
				modulus := par.PlaintextModulus()
				for j := 0; j < size; j++ {
					slot := (first + j) % slots
					out[owner].main[lane][slot] = (out[owner].main[lane][slot] + shared[owner].main[lane][j]) % modulus
					out[owner].twin[lane][slot] = (out[owner].twin[lane][slot] + shared[owner].twin[lane][j]) % modulus
				}
			}
			shared[owner].Close()
		}
		first += size
	}
	return out, alpha
}
func (f *sharingFixture) Product(t *testing.T, x, y []LaneShare, alpha []uint64, bound *big.Int, first, label string) *big.Int {
	v, cost := sharedProduct(t, f.p, f.owners, f.keys, f.uploads, x, y, alpha, bound, first, label)
	f.cost.add(cost)
	return v
}
func (f *sharingFixture) IntegerFactors(parts [][]*big.Int) []LaneShare {
	out := make([]LaneShare, len(parts))
	for owner, values := range parts {
		for _, par := range f.p.Params {
			v := make([]uint64, len(values))
			for i, x := range values {
				v[i] = residue(x, par.PlaintextModulus())
			}
			out[owner].main = append(out[owner].main, v)
		}
	}
	return out
}
func (f *sharingFixture) Measurement() map[string]any {
	return map[string]any{"serialized_payload_bytes": f.cost.Bytes, "scheduled_rounds": f.cost.Rounds, "uploads": f.cost.Uploads, "cross_sums": f.cost.CrossSums}
}

// Completed score passes never reuse these encrypted share uploads. Keys and
// live reciprocal shares stay in the session; freeing this cache changes no
// protocol message or numerical operation.
func (f *sharingFixture) ForgetUploads() {
	for name := range f.uploads {
		delete(f.uploads, name)
	}
}

func fixtureRequire(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// DealerTotalsForTest reconstructs converted synthetic aggregates at the
// explicitly trusted test dealer. It is not a production chain-to-MPC entry
// and its output never crosses the fixture's client boundary.
func (f *sharingFixture) DealerTotalsForTest(t *testing.T, shares []LaneShare, alpha []uint64, bound *big.Int) []*big.Int {
	t.Helper()
	out := make([]*big.Int, len(shares[0].main[0]))
	for slot := range out {
		residues := make([]uint64, len(f.p.Params))
		for lane, par := range f.p.Params {
			modulus := par.PlaintextModulus()
			var twin uint64
			for _, share := range shares {
				residues[lane] = (residues[lane] + share.main[lane][slot]) % modulus
				twin = (twin + share.twin[lane][slot]) % modulus
			}
			if twin != mulMod(residues[lane], alpha[lane], modulus) {
				t.Fatal("dealer entry twin differs")
			}
		}
		var err error
		out[slot], err = Reconstruct(f.p, residues, bound)
		fixtureRequire(t, err)
	}
	return out
}
