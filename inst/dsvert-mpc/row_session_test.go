package main

import (
	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"math/big"
	"os"
	"testing"
)

func TestProtectedRowGraph(t *testing.T) {
	t.Run("direct", func(t *testing.T) { testProtectedRowGraph(t, false) })
	t.Run("packed", func(t *testing.T) { testProtectedRowGraph(t, true) })
	t.Run("mixed", func(t *testing.T) { testProtectedRowGraph(t, true, true) })
	t.Run("repeated", func(t *testing.T) { testProtectedRowGraph(t, true, true, true) })
}
func testProtectedRowGraph(t *testing.T, packed bool, mixed ...bool) {
	fs, hs, alignment, trust := federationFixture(t, 2)
	rows := 8193
	a, b := fs[0].self.Body.Key, fs[1].self.Body.Key
	spec := chainSpec{Name: "protected-row", Alignment: "aligned", Model: "synthetic-model", Route: []string{b, a, b}, Factors: []string{"factor", "factor", "factor"}, Totals: []string{"a", "b", "cross"}, Rows: rows, Maximum: "4", Row: &rowGraph{Packed: packed, Inputs: 2, Branches: []rowBranch{{Inputs: []int{0, 1}, Send: true}, {Inputs: []int{0}, Send: true}}, Outputs: []rowOutput{{Branch: 0, Owner: a, Totals: []string{"a"}}, {Branch: 0, Owner: b, Totals: []string{"b"}}, {Branch: 1, Owner: b, Totals: []string{"cross"}}}}}
	if len(mixed) > 0 {
		spec.Row.PackedOwner = b
	}
	if len(mixed) > 1 {
		spec.Row.Branches[0].Inputs = []int{0, 1, 0}
	}
	admission := crossAdmission{Rows: rows, Columns: 3, Subset: 10, Tab: 3, GLM: .33, Variables: map[string]bool{"factor": true, "a": true, "b": true, "cross": true}}
	ss := []*chainSession{}
	byKey := map[string]*chainSession{}
	rr := map[string]*rowSession{}
	for _, f := range fs {
		chainRequire(t, f.bind(hs, alignment, trust))
		f.ready = true
		t.Cleanup(f.closeChainKeys)
		s, err := newChainSession(f, spec, admission)
		chainRequire(t, err)
		terms := int64(2)
		if len(mixed) > 1 {
			terms = 3
		}
		if s.bound.Cmp(big.NewInt(int64(rows)*terms*4*4*4)) != 0 {
			t.Fatal("Row bound must include every certified term")
		}
		ss = append(ss, s)
		byKey[f.self.Body.Key] = s
		rr[f.self.Body.Key] = newRowSession(s)
		t.Cleanup(rr[f.self.Body.Key].close)
	}
	chainHandshake(t, ss, byKey)
	release := func(evaluator string) []*big.Int {
		e := rr[evaluator]
		messages, left, plan, err := e.release()
		chainRequire(t, err)
		shares := map[string]xsum.Parts{}
		alphas := map[string][]uint64{}
		for _, key := range plan.Names {
			shares[key], alphas[key], err = rr[key].share(messages[key])
			chainRequire(t, err)
		}
		bounds := make([]*big.Int, plan.Outputs)
		for i := range bounds {
			bounds[i] = e.s.bound
		}
		totals, err := xsum.OpenChain(e.s.profile, plan, left, shares, alphas, bounds)
		chainRequire(t, err)
		ms := map[string]map[string]string{}
		for k, r := range rr {
			ms[k], err = r.verify(true)
			chainRequire(t, err)
		}
		for from, m := range ms {
			for to, v := range m {
				chainRequire(t, rr[to].ack(from, v))
			}
		}
		return totals
	}
	want := []*big.Int{new(big.Int), new(big.Int), new(big.Int)}
	for start := 0; start < rows; start += ss[0].profile.Params[0].N() {
		n := min(ss[0].profile.Params[0].N(), rows-start)
		v := make([][]*big.Int, 6)
		for k := range v {
			v[k] = make([]*big.Int, n)
			for i := range v[k] {
				v[k][i] = big.NewInt(int64((start+i+k)%5 - 2))
			}
		}
		for i := 0; i < n; i++ {
			u := new(big.Int).Add(new(big.Int).Mul(v[0][i], v[2][i]), new(big.Int).Mul(v[1][i], v[3][i]))
			if len(mixed) > 1 {
				u.Add(u, new(big.Int).Mul(v[0][i], v[2][i]))
			}
			want[0].Add(want[0], new(big.Int).Mul(u, v[4][i]))
			want[1].Add(want[1], new(big.Int).Mul(u, v[5][i]))
			want[2].Add(want[2], new(big.Int).Mul(new(big.Int).Mul(v[0][i], v[2][i]), v[5][i]))
		}
		for k := 0; k < 2; k++ {
			m, err := rr[b].upload(v[k])
			chainRequire(t, err)
			chainRequire(t, rr[a].receiveInput(m))
		}
		release(a)
		for branch := 0; branch < 2; branch++ {
			w := v[2:4]
			if len(mixed) > 1 {
				w = [][]*big.Int{v[2], v[3], v[2]}
			}
			if branch == 1 {
				w = v[2:3]
			}
			chainRequire(t, rr[a].combine(w))
			if branch == 0 {
				chainRequire(t, rr[a].evaluate(0, [][]*big.Int{v[4]}))
			}
			m, err := rr[a].forward()
			chainRequire(t, err)
			chainRequire(t, rr[b].receiveRow(m))
			chainRequire(t, rr[b].evaluate(branch+1, [][]*big.Int{v[5]}))
			for _, r := range rr {
				chainRequire(t, r.next())
			}
		}
	}
	folders := []string{rr[a].spool, rr[b].spool}
	for _, dir := range folders {
		if st, e := os.Stat(dir); e != nil || st.Mode().Perm() != 0700 {
			t.Fatal("Missing private accumulator folder")
		}
	}
	for k, owner := range []string{a, b, b} {
		got := release(owner)
		if len(got) != 1 || got[0].Cmp(want[k]) != 0 {
			t.Fatalf("total %d: got %v want %v", k, got, want[k])
		}
	}
	for _, dir := range folders {
		if _, e := os.Stat(dir); !os.IsNotExist(e) {
			t.Fatal("Completed accumulator folder retained")
		}
	}
	for _, r := range rr {
		if r.s.phase != "closed" || r.current != nil || r.inputs != nil || r.totals != nil {
			t.Fatal("row graph retained completed state")
		}
	}
}

func TestRowSpoolFederationCleanup(t *testing.T) {
	folder, err := os.MkdirTemp(t.TempDir(), "row-")
	chainRequire(t, err)
	chainRequire(t, os.WriteFile(folder+"/tile", []byte("working ciphertext"), 0600))
	f := &federation{}
	s := &chainSession{f: f, phase: "closed"}
	r := &rowSession{s: s, spool: folder}
	chainJobs["row-cleanup-test"] = &chainJob{session: s, row: r}
	f.closeChainKeys()
	if _, err = os.Stat(folder); !os.IsNotExist(err) {
		t.Fatal("Cancelled row accumulation retained")
	}
	if chainJobs["row-cleanup-test"] != nil {
		t.Fatal("Cancelled row job retained")
	}
}
