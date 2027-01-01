//go:build dsvert_p5_test

package mpc

// Step M is an opt-in synthetic composition, never a worker command. The
// existing chain fixture ends at the step-11 test dealer; only authenticated
// shares enter the online calculation. Entry is deliberately not implemented.
import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
)

// mPermit is owner-local and bound to the exact frozen session plan. The only
// clear engine output received by an owner is the checked aggregate bit.
type mPermit struct {
	session *Session
	digest  [32]byte
	pass    bool
}

func mOwnerBit(s *Session, label string, pass value) (mPermit, error) {
	s.store("pass", pass)
	opened, err := s.open(label+"/bit", []value{pass})
	if err != nil {
		return mPermit{}, err
	}
	if err = s.Check(label); err != nil {
		return mPermit{}, err
	}
	if !opened[0].IsInt64() || opened[0].Int64() < 0 || opened[0].Int64() > 1 {
		return mPermit{}, errors.New("invalid checked decision bit")
	}
	// Close this batch without sending a total to the client.
	if _, err = s.Exit([]string{"pass"}); err != nil {
		return mPermit{}, err
	}
	digest, err := s.plan.Digest()
	return mPermit{s, digest, opened[0].Sign() == 1}, err
}

func (g mPermit) release(s *Session, digest [32]byte, names []string) ([][]byte, error) {
	if !g.pass || g.session != s || g.digest != digest || s.closed {
		return nil, errors.New("protected decision required for this plan")
	}
	if err := s.Begin("client-result"); err != nil {
		return nil, err
	}
	if err := s.Check("client-result"); err != nil {
		return nil, err
	}
	return s.Release(names)
}

// Integer c is a nonnegative chain count. c*(tab-c)<1 is exactly
// c==0 OR c>=tab, so zero needs no equality test or extra opened bit.
// One integer product and one Catrina-de Hoogh comparison per count.
func mCellBit(s *Session, label string, count value, tab *big.Int, width uint) (value, error) {
	p, err := s.products(label+"/range", []value{count}, []value{s.minus(s.public(tab), count)})
	if err != nil {
		return value{}, err
	}
	return s.ltzValue(label+"/compare", s.minus(p[0], s.public(big.NewInt(1))), width)
}

func mAnd(s *Session, label string, bits []value) (value, error) {
	if len(bits) == 0 {
		return s.public(big.NewInt(1)), nil
	}
	for round := 0; len(bits) > 1; round++ {
		a, b := []value{}, []value{}
		for i := 0; i+1 < len(bits); i += 2 {
			a, b = append(a, bits[i]), append(b, bits[i+1])
		}
		next, err := s.products(fmt.Sprintf("%s/%d", label, round), a, b)
		if err != nil {
			return value{}, err
		}
		if len(bits)%2 != 0 {
			next = append(next, bits[len(bits)-1])
		}
		bits = next
	}
	return bits[0], nil
}

type mCountsRequest struct {
	Name, Mode string
	Owners     int
	// [aligned person][owner][N, count0, ...]. Each factor is 0 or 1;
	// each owner has already multiplied its private eligibility into it.
	Terms       [][][]int64
	Tab, Subset []int64
	GLM         []string
	Parameters  int64
	Revisions   []string
}

func mCountPlan(t *testing.T, d mCountsRequest) (Plan, int, *big.Int, *big.Rat, uint) {
	t.Helper()
	if d.Owners < 2 || d.Owners > 3 || len(d.Terms) == 0 || len(d.Terms[0]) != d.Owners || len(d.Terms[0][0]) < 1 ||
		len(d.Tab) != d.Owners || len(d.Subset) != d.Owners || len(d.GLM) != d.Owners || len(d.Revisions) != d.Owners ||
		(d.Mode != "table" && d.Mode != "admission") || d.Parameters < 0 {
		t.Fatal("invalid synthetic count plan")
	}
	m := len(d.Terms[0][0])
	tab, subset := int64(1), int64(1)
	glm := big.NewRat(1, 1)
	for o := 0; o < d.Owners; o++ {
		g, ok := new(big.Rat).SetString(d.GLM[o])
		if !ok || g.Sign() <= 0 || d.Tab[o] < 1 || d.Subset[o] < 1 || d.Revisions[o] == "" {
			t.Fatal("invalid disclosure settings")
		}
		tab, subset = max(tab, d.Tab[o]), max(subset, d.Subset[o])
		if o == 0 || g.Cmp(glm) < 0 {
			glm.Set(g)
		}
	}
	n := big.NewInt(int64(len(d.Terms)))
	b := new(big.Int).Add(n, big.NewInt(max(tab, subset)))
	b.Mul(b, b).Add(b, new(big.Int).Mul(big.NewInt(d.Parameters+1), glm.Denom()))
	b.Add(b, new(big.Int).Mul(n, glm.Num()))
	width := uint(b.BitLen() + 2)
	p := testPlan(d.Owners)
	p.Family, p.Job = "hidden-"+d.Mode, d.Name
	settings, _ := json.Marshal([]any{d.Tab, d.Subset, d.GLM, d.Parameters, m})
	p.Cohort = string(settings)
	p.Wires, p.Releases, p.Exits = nil, nil, []string{"pass"}
	p.MemoryBytes = 256 << 20
	for o := range p.Sources {
		p.Sources[o].Revision = d.Revisions[o]
	}
	for j := 0; j < m; j++ {
		name := fmt.Sprintf("count/%d", j)
		p.Wires = append(p.Wires, Wire{Name: name, Op: "input", Bound: n.String(), Minimum: "0", Owner: p.Owners[0]})
		if (d.Mode == "table" && j > 0) || (d.Mode == "admission" && j == 0) {
			p.Releases = append(p.Releases, name)
		}
	}
	p.Wires = append(p.Wires, Wire{Name: "pass", Op: "input", Bound: "1", Owner: p.Owners[0]},
		Wire{Name: "internal-bound", Op: "input", Bound: pow2(width).String(), Owner: p.Owners[0]})
	var err error
	p, err = p.WithSizedField()
	if err != nil {
		t.Fatal(err)
	}
	return p, m, big.NewInt(subset), glm, width
}

func mClientTotals(t *testing.T, r *coxRunner, replies [][][]byte) []int64 {
	t.Helper()
	if len(replies[0]) == 0 {
		return nil
	}
	out := make([]int64, len(replies[0]))
	for j := range out {
		v := new(big.Int)
		for _, reply := range replies {
			if len(reply) != len(out) {
				t.Fatal("incomplete client reply")
			}
			v = r.sessions[0].field.add(v, new(big.Int).SetBytes(reply[j]))
		}
		if !v.IsInt64() {
			t.Fatal("client count overflow")
		}
		out[j] = v.Int64()
	}
	return out
}

func runHiddenCounts(t *testing.T, d mCountsRequest) map[string]any {
	t.Helper()
	start := time.Now()
	p, m, subset, glm, width := mCountPlan(t, d)
	terms := make([][][]*big.Int, len(d.Terms))
	for i, row := range d.Terms {
		if len(row) != d.Owners {
			t.Fatal("count roster")
		}
		terms[i] = make([][]*big.Int, d.Owners)
		for o, part := range row {
			if len(part) != m {
				t.Fatal("count shape")
			}
			terms[i][o] = make([]*big.Int, m)
			for j, x := range part {
				if x < 0 || x > 1 || (j > 0 && x > part[0]) {
					t.Fatal("count factors must include eligibility")
				}
				terms[i][o][j] = big.NewInt(x)
			}
		}
	}
	bound := big.NewInt(int64(len(terms)))
	chain := cross.NewSyntheticShares(t, d.Owners, 1, bound)
	shares, alpha := chain.Convert(t, terms)
	counts := chain.DealerTotalsForTest(t, shares, alpha, bound)
	r := newCoxRunner(t, p, "dealer", "")
	defer r.Close()
	for j, c := range counts {
		r.entry(t, fmt.Sprintf("count/%d", j), c)
	}
	replies := make([][][]byte, d.Owners)
	bits := make([]bool, d.Owners)
	digest, _ := p.Digest()
	tab := big.NewInt(d.Tab[0])
	for _, v := range d.Tab[1:] {
		if v > tab.Int64() {
			tab.SetInt64(v)
		}
	}
	r.run(t, func(o int, s *Session) error {
		if b, e := (mPermit{}).release(s, digest, p.Releases); e == nil || b != nil {
			return errors.New("result available before decision")
		}
		if err := s.Begin("admission"); err != nil {
			return err
		}
		passed := []value{}
		for j := 1; j < m; j++ {
			b, e := mCellBit(s, fmt.Sprintf("cell/%d", j), s.values[fmt.Sprintf("count/%d", j)], tab, width)
			if e != nil {
				return e
			}
			passed = append(passed, b)
		}
		// N>=subset, with equality accepted. N itself stays protected.
		n := s.values["count/0"]
		b, err := s.ltzValue("subset", s.minus(s.public(new(big.Int).Sub(subset, big.NewInt(1))), n), width)
		if err != nil {
			return err
		}
		passed = append(passed, b)
		if d.Mode == "admission" {
			// R glmDS1 refuses p > nfilter.glm*N, not equality.
			v := s.minus(s.public(new(big.Int).Sub(new(big.Int).Mul(big.NewInt(d.Parameters), glm.Denom()), big.NewInt(1))), s.times(n, glm.Num()))
			b, err = s.ltzValue("saturation", v, width)
			if err != nil {
				return err
			}
			passed = append(passed, b)
		}
		pass, err := mAnd(s, "all", passed)
		if err != nil {
			return err
		}
		g, err := mOwnerBit(s, "admission", pass)
		if err != nil {
			return err
		}
		bits[o] = g.pass
		wrong := digest
		wrong[0] ^= 1
		if b, e := g.release(s, wrong, p.Releases); e == nil || b != nil {
			return errors.New("decision accepted for another plan")
		}
		if !g.pass {
			if b, e := g.release(s, digest, p.Releases); e == nil || b != nil {
				return errors.New("refused count was released")
			}
			return nil
		}
		replies[o], err = g.release(s, digest, p.Releases)
		return err
	})
	for _, b := range bits {
		if b != bits[0] {
			t.Fatal("owner decisions disagree")
		}
	}
	return map[string]any{"name": d.Name, "mode": d.Mode, "owners": d.Owners, "pass": bits[0], "owner_bits": bits,
		"client_counts": mClientTotals(t, r, replies), "owner_count_releases": 0, "released_bits": 1,
		"cell_comparisons": m - 1, "chain": chain.Measurement(), "engine_peer_bytes": r.count.Bytes,
		"engine_rounds": r.count.Rounds, "wall_seconds": time.Since(start).Seconds(), "field_bits": r.sessions[0].field.prime.BitLen(),
		"entry": "test dealer", "preprocessing": "dealer", "production_release": false, "plan_digest": fmt.Sprintf("%x", digest)}
}

func TestHiddenCountsFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_COUNTS_INPUT")
	if path == "" {
		t.Skip("explicit synthetic hidden-count fixture")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var requests []mCountsRequest
	if err = json.Unmarshal(data, &requests); err != nil || len(requests) == 0 {
		t.Fatal("invalid count fixtures", err)
	}
	results := []map[string]any{}
	for _, d := range requests {
		t.Run(d.Name, func(t *testing.T) { results = append(results, runHiddenCounts(t, d)) })
	}
	data, err = json.Marshal(results)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(os.Getenv("DSVERT_P5_COUNTS_OUTPUT"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestHiddenCountPredicate(t *testing.T) {
	for _, owners := range []int{2, 3} {
		for _, tab := range []int64{1, 3, 5} {
			for count := int64(0); count <= 7; count++ {
				t.Run(fmt.Sprintf("%d/%d/%d", owners, tab, count), func(t *testing.T) {
					d := mCountsRequest{Name: t.Name(), Mode: "table", Owners: owners, Terms: make([][][]int64, 8)}
					d.Terms[0] = make([][]int64, owners)
					for o := 0; o < owners; o++ {
						d.Terms[0][o] = []int64{1, 1}
						d.Tab, d.Subset, d.GLM, d.Revisions = append(d.Tab, tab), append(d.Subset, 1), append(d.GLM, "1/3"), append(d.Revisions, "fixture")
					}
					p, _, _, _, width := mCountPlan(t, d)
					r := newCoxRunner(t, p, "dealer", "")
					defer r.Close()
					r.entry(t, "count/1", big.NewInt(count))
					r.run(t, func(o int, s *Session) error {
						if _, e := s.Entry("count/1", nil, 0); !errors.Is(e, ErrEntry) {
							return errors.New("production entry changed")
						}
						if err := s.Begin("predicate"); err != nil {
							return err
						}
						bit, err := mCellBit(s, "cell", s.values["count/1"], big.NewInt(tab), width)
						if err != nil {
							return err
						}
						if v, e := s.Release(p.Releases); v != nil || e == nil {
							return errors.New("release before MAC check")
						}
						permit, err := mOwnerBit(s, "predicate", bit)
						if err != nil {
							return err
						}
						if permit.pass != (count == 0 || count >= tab) {
							return errors.New("count predicate differs from dsBase")
						}
						if v, e := permit.release(r.sessions[(o+1)%owners], permit.digest, p.Releases); v != nil || e == nil {
							return errors.New("permit accepted by another session")
						}
						return nil
					})
				})
			}
		}
	}
}

func TestHiddenCountsConcurrent(t *testing.T) {
	for _, owners := range []int{2, 3} {
		t.Run(fmt.Sprint(owners), func(t *testing.T) {
			for analyst := 0; analyst < 2; analyst++ {
				t.Run(fmt.Sprint(analyst), func(t *testing.T) {
					t.Parallel()
					// Same public plan, different private cohorts: one must refuse
					// without preventing the other analyst's admitted release.
					d := mCountsRequest{Name: "simultaneous", Mode: "table", Owners: owners, Terms: make([][][]int64, 12)}
					for o := 0; o < owners; o++ {
						d.Tab, d.Subset, d.GLM, d.Revisions = append(d.Tab, 3), append(d.Subset, 3), append(d.GLM, "1/3"), append(d.Revisions, "private-frame")
					}
					for i := range d.Terms {
						d.Terms[i] = make([][]int64, owners)
						for o := 0; o < owners; o++ {
							d.Terms[i][o] = []int64{1, 1, 1}
							if o == 0 {
								if i < 1+2*analyst {
									d.Terms[i][o][2] = 0
								} else {
									d.Terms[i][o][1] = 0
								}
							}
						}
					}
					result := runHiddenCounts(t, d)
					if result["pass"] != (analyst == 1) {
						t.Fatal("concurrent analyst decisions mixed")
					}
				})
			}
		})
	}
}
