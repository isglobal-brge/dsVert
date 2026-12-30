//go:build dsvert_p5_test

package cross

// Complete synthetic C3-C5 driver. All owner states coexist only in this test
// executable. No worker endpoint calls it. Each cross sum uses the ordinary
// independently checked upload, zeros, flooded partial decryption and probe.
import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"math/big"
	"testing"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"golang.org/x/crypto/sha3"
)

func laneFactors(t *testing.T, p Profile, v [][]uint64) []*big.Int {
	t.Helper()
	modulus := big.NewInt(1)
	for _, par := range p.Params {
		modulus.Mul(modulus, new(big.Int).SetUint64(par.PlaintextModulus()))
	}
	bound := new(big.Int).Rsh(modulus, 1)
	out := make([]*big.Int, len(v[0]))
	for j := range out {
		res := make([]uint64, len(p.Params))
		for l := range res {
			res[l] = v[l][j]
		}
		var err error
		out[j], err = Reconstruct(p, res, bound)
		fixtureRequire(t, err)
	}
	return out
}
func emptyParts(p Profile, n int) Parts {
	out := Parts{}
	for range p.Params {
		a, b := make([]*big.Int, n), make([]*big.Int, n)
		for i := range a {
			a[i] = new(big.Int)
			b[i] = new(big.Int)
		}
		out.Main = append(out.Main, a)
		out.Check = append(out.Check, b)
	}
	return out
}
func addParts(p Profile, a *Parts, b Parts) {
	for l, par := range p.Params {
		q := par.RingQ().ModulusAtLevel[par.MaxLevel()]
		for i := range a.Main[l] {
			a.Main[l][i].Add(a.Main[l][i], b.Main[l][i]).Mod(a.Main[l][i], q)
			a.Check[l][i].Add(a.Check[l][i], b.Check[l][i]).Mod(a.Check[l][i], q)
		}
	}
}
func scalarPhase(t *testing.T, par bgv.Parameters, scale, v uint64) *big.Int {
	t.Helper()
	pt := bgv.NewPlaintext(par, par.MaxLevel())
	pt.IsBatched = false
	pt.Scale = rlwe.NewScaleModT(scale, par.PlaintextModulus())
	fixtureRequire(t, bgv.NewEncoder(par).Encode([]uint64{v}, pt))
	par.RingQ().INTT(pt.Value, pt.Value)
	res := make([]uint64, par.QCount())
	for j := range res {
		res[j] = pt.Value.Coeffs[j][0]
	}
	return coefficient(par, res)
}

type productMeasure struct {
	Bytes     int64 `json:"serialized_payload_bytes"`
	Rounds    int   `json:"scheduled_rounds"`
	Uploads   int   `json:"uploads"`
	CrossSums int   `json:"cross_sums"`
}

func (a *productMeasure) add(b productMeasure) {
	a.Bytes += b.Bytes
	a.Rounds += b.Rounds
	a.Uploads += b.Uploads
	a.CrossSums += b.CrossSums
}

// Each source's cross terms and local diagonal are accumulated before release.
// Independent pairwise pads for main/twin hide these source subtotals. The
// ordinary alpha check still checks each masked subtotal and its linear probe;
// only their sum is subjected to the C4 conversion-twin check and CRT bound.
func sharedProduct(t *testing.T, p Profile, parents []*Owner, keys map[string]*Evaluator, uploads map[string][]Upload, x, y []LaneShare, alpha []uint64, bound *big.Int, firstName, label string) (*big.Int, productMeasure) {
	t.Helper()
	count := len(x)
	if count < 2 || len(y) != count {
		t.Fatal("product roster")
	}
	ctx := parents[0].context
	owners := parents
	evaluators := make([]*Evaluator, count)
	for i, o := range owners {
		evaluators[i] = keys[o.name]
	}
	// In the native workers these seeds come from their existing plan-bound
	// pairwise channels; the synthetic fixture creates fresh per-session seeds.
	seeds := map[[2]int][]byte{}
	for i := 0; i < count; i++ {
		for j := i + 1; j < count; j++ {
			seeds[[2]int{i, j}] = make([]byte, 32)
			_, err := rand.Read(seeds[[2]int{i, j}])
			fixtureRequire(t, err)
		}
	}
	defer func() {
		for _, seed := range seeds {
			clear(seed)
		}
	}()
	totals := [2][]uint64{make([]uint64, len(p.Params)), make([]uint64, len(p.Params))}
	var cost productMeasure
	for check := 0; check < 2; check++ {
		for i, o := range owners {
			first := x[i].main
			if check == 1 {
				first = x[i].twin
			}
			cacheKey := fmt.Sprintf("%s/%d", firstName, check)
			if uploads[cacheKey] == nil {
				uploads[cacheKey] = make([]Upload, count)
			}
			u := uploads[cacheKey][i]
			if len(u.Main) == 0 {
				var err error
				u, err = o.Encrypt(o.chainInput, laneFactors(t, p, first))
				fixtureRequire(t, err)
				o.chainInput++
				uploads[cacheKey][i] = u
				cost.Uploads++
				for _, b := range append(append([][]byte{}, u.Main...), u.Check...) {
					cost.Bytes += int64((count - 1) * len(b))
				}
			}
			left, right := emptyParts(p, 2), emptyParts(p, 2)
			var plan ReleasePlan
			for j := range owners {
				if j == i {
					continue
				}
				batch, err := evaluators[i].Begin(1)
				fixtureRequire(t, err)
				fixtureRequire(t, batch.Add(u, [][]*big.Int{laneFactors(t, p, y[j].main)}))
				request, l, rp, err := batch.Finish()
				fixtureRequire(t, err)
				r, _, err := o.Share(request, rp)
				fixtureRequire(t, err)
				plan = rp
				addParts(p, &left, l)
				addParts(p, &right, r)
				cost.CrossSums++
				for _, packets := range [][][][]byte{request.DirectMain, request.DirectCheck} {
					for _, lane := range packets {
						for _, b := range lane {
							cost.Bytes += int64((count - 1) * len(b))
						}
					}
				}
			}
			for lane, par := range p.Params {
				modulus := par.PlaintextModulus()
				local := uint64(0)
				for j, v := range first[lane] {
					local = (local + mulMod(v, y[i].main[lane][j], modulus)) % modulus
				}
				for j := range owners {
					if i == j {
						continue
					}
					a, b := min(i, j), max(i, j)
					mac := hmac.New(sha256.New, seeds[[2]int{a, b}])
					fmt.Fprintf(mac, "%x/%s/%d/%d", ctx, label, check, lane)
					stream := sha3.NewShake256()
					stream.Write(mac.Sum(nil))
					pad, err := rand.Int(stream, new(big.Int).SetUint64(modulus))
					fixtureRequire(t, err)
					if i < j {
						local = (local + pad.Uint64()) % modulus
					} else {
						local = (local + modulus - pad.Uint64()) % modulus
					}
				}
				q := par.RingQ().ModulusAtLevel[par.MaxLevel()]
				right.Main[lane][0].Add(right.Main[lane][0], scalarPhase(t, par, plan.Scale[lane], local)).Mod(right.Main[lane][0], q)
				right.Check[lane][0].Add(right.Check[lane][0], scalarPhase(t, par, plan.Scale[lane], mulMod(local, o.alpha[lane], modulus))).Mod(right.Check[lane][0], q)
				// Explicitly check the sum of all floods and a spare rounding term fits.
				need := new(big.Int).Mul(plan.Radius[lane], big.NewInt(int64(4*(count-1)+2)))
				need.Mul(need, new(big.Int).SetUint64(modulus))
				if need.Cmp(q) >= 0 {
					t.Fatal("summed ordinary cross-sum floods exceed capacity")
				}
			}
			masked, err := OpenResidues(p, plan, left, right, o.alpha)
			fixtureRequire(t, err)
			for lane, par := range p.Params {
				totals[check][lane] = (totals[check][lane] + masked[0][lane]) % par.PlaintextModulus()
				cost.Bytes += int64(4 * len(plan.Targets) * (par.RingQ().ModulusAtLevel[par.MaxLevel()].BitLen() + 7) / 8)
			}
		}
	}
	for lane, par := range p.Params {
		if totals[1][lane] != mulMod(totals[0][lane], alpha[lane], par.PlaintextModulus()) {
			t.Fatal("chain conversion twin check failed")
		}
	}
	out, err := Reconstruct(p, totals[0], bound)
	fixtureRequire(t, err)
	cost.Rounds = 4
	return out, cost
}
