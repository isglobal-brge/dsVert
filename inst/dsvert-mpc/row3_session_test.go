package main

import (
	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"math/big"
	"reflect"
	"strconv"
	"testing"
)

func TestAdaptiveRowOutputPlan(t *testing.T) {
	fs, hs, alignment, trust := federationFixture(t, 3)
	chainRequire(t, fs[0].bind(hs, alignment, trust))
	fs[0].ready = true
	t.Cleanup(fs[0].closeChainKeys)
	a, b, c := fs[0].self.Body.Key, fs[1].self.Body.Key, fs[2].self.Body.Key
	names := make([]string, 512)
	variables := map[string]bool{"factor": true}
	for i := range names {
		names[i] = "total" + strconv.Itoa(i+1)
		variables[names[i]] = true
	}
	graph := &rowGraph{Inputs: 1, Branches: []rowBranch{{Inputs: []int{0}, Send: true}},
		Combos: []rowCombo{{Branches: []int{0}}}, Outputs: []rowOutput{{Branch: 0, Owner: a, Totals: names}}}
	spec := chainSpec{Name: "adaptive-row", Alignment: "aligned", Model: "synthetic-model", Route: []string{c, b, a},
		Factors: []string{"factor", "factor", "factor"}, Totals: names, Rows: 200, Maximum: "4", Row: graph}
	admission := crossAdmission{Rows: 200, Columns: 3, Subset: 10, Tab: 3, GLM: .33, Variables: variables}
	if _, err := newChainSession(fs[0], spec, admission); err == nil {
		t.Fatal("legacy output tile should exceed the working-set or transfer budget")
	}
	graph.AdaptiveOutputs = true
	s, err := newChainSession(fs[0], spec, admission)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	if len(s.spec.Row.Outputs) <= 1 || len(graph.Outputs) != 1 || len(graph.Outputs[0].Totals) != len(names) {
		t.Fatal("subdivision must retain the original graph and split its oversized tile")
	}
	var totals []string
	for _, o := range s.spec.Row.Outputs {
		if o.Branch != 0 || o.Owner != a {
			t.Fatal("subdivision changed a total's evaluator or combination")
		}
		if _, err := xsum.NewChainTotals(s.profile, nil, len(o.Totals)); err != nil {
			t.Fatal(err)
		}
		totals = append(totals, o.Totals...)
	}
	if !reflect.DeepEqual(totals, names) || !reflect.DeepEqual(s.spec.Totals, names) {
		t.Fatal("subdivision changed the authorized total list")
	}
}

// Three owners on route C, B, A: C uploads two basis factors, B forwards two
// combinations, A combines them twice, evaluates and passes rows on to B and C.
func TestProtectedRowGraphThree(t *testing.T) {
	fs, hs, alignment, trust := federationFixture(t, 3)
	rows := 16385
	a, b, c := fs[0].self.Body.Key, fs[1].self.Body.Key, fs[2].self.Body.Key
	graph := &rowGraph{Inputs: 2,
		Branches: []rowBranch{{Inputs: []int{0, 1}, Send: true}, {Inputs: []int{0}, Send: true}},
		Combos:   []rowCombo{{Branches: []int{0, 1}, Send: []string{c, b}}, {Branches: []int{1}, Send: []string{b}}},
		Outputs: []rowOutput{{Branch: 0, Owner: a, Totals: []string{"a"}}, {Branch: 0, Owner: b, Totals: []string{"b"}},
			{Branch: 0, Owner: c, Totals: []string{"c"}}, {Branch: 1, Owner: b, Totals: []string{"cross"}}}}
	spec := chainSpec{Name: "protected-row-three", Alignment: "aligned", Model: "synthetic-model", Route: []string{c, b, a},
		Factors: []string{"factor", "factor", "factor"}, Totals: []string{"a", "b", "c", "cross"}, Rows: rows, Maximum: "4", Row: graph}
	admission := crossAdmission{Rows: rows, Columns: 3, Subset: 10, Tab: 3, GLM: .33,
		Variables: map[string]bool{"factor": true, "a": true, "b": true, "c": true, "cross": true}}
	ss := []*chainSession{}
	byKey := map[string]*chainSession{}
	rr := map[string]*rowSession{}
	for _, f := range fs {
		chainRequire(t, f.bind(hs, alignment, trust))
		f.ready = true
		t.Cleanup(f.closeChainKeys)
		s, err := newChainSession(f, spec, admission)
		chainRequire(t, err)
		if s.bound.Cmp(big.NewInt(int64(rows)*2*2*4*4*4*4)) != 0 {
			t.Fatal("Three-owner row bound must include both combination levels")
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
	want := []*big.Int{new(big.Int), new(big.Int), new(big.Int), new(big.Int)}
	mul := func(x ...*big.Int) *big.Int {
		z := big.NewInt(1)
		for _, y := range x {
			z.Mul(z, y)
		}
		return z
	}
	for start := 0; start < rows; start += ss[0].profile.Params[0].N() {
		n := min(ss[0].profile.Params[0].N(), rows-start)
		v := make([][]*big.Int, 9)
		for k := range v {
			v[k] = make([]*big.Int, n)
			for i := range v[k] {
				v[k][i] = big.NewInt(int64((start+3*i+k)%7 - 3))
			}
		}
		for i := 0; i < n; i++ {
			b0 := new(big.Int).Add(mul(v[0][i], v[2][i]), mul(v[1][i], v[3][i]))
			b1 := mul(v[0][i], v[2][i])
			c0 := new(big.Int).Add(mul(b0, v[4][i]), mul(b1, v[5][i]))
			c1 := mul(b1, v[4][i])
			want[0].Add(want[0], mul(c0, v[6][i]))
			want[1].Add(want[1], mul(c0, v[7][i]))
			want[2].Add(want[2], mul(c0, v[8][i]))
			want[3].Add(want[3], mul(c1, v[7][i]))
		}
		for k := 0; k < 2; k++ {
			m, err := rr[c].upload(v[k])
			chainRequire(t, err)
			chainRequire(t, rr[b].receiveInput(m))
		}
		release(b)
		for branch := 0; branch < 2; branch++ {
			w := v[2:4]
			if branch == 1 {
				w = v[2:3]
			}
			chainRequire(t, rr[b].combine(w))
			m, err := rr[b].forward()
			chainRequire(t, err)
			chainRequire(t, rr[a].receiveBranch(m))
			for _, r := range rr {
				chainRequire(t, r.next())
			}
		}
		release(a)
		for combo := 0; combo < 2; combo++ {
			w := v[4:6]
			if combo == 1 {
				w = v[4:5]
			}
			chainRequire(t, rr[a].combine2(w))
			if combo == 0 {
				chainRequire(t, rr[a].evaluate(0, [][]*big.Int{v[6]}))
			}
			for _, dest := range graph.Combos[combo].Send {
				m, err := rr[a].forwardCombo(dest)
				chainRequire(t, err)
				chainRequire(t, rr[dest].receiveCombo(m))
				index, weight := 3, v[7]
				if combo == 0 && dest == b {
					index = 1
				} else if combo == 0 {
					index, weight = 2, v[8]
				}
				chainRequire(t, rr[dest].evaluate(index, [][]*big.Int{weight}))
			}
			for _, r := range rr {
				chainRequire(t, r.next())
			}
		}
	}
	for k, owner := range []string{a, b, c, b} {
		got := release(owner)
		if len(got) != 1 || got[0].Cmp(want[k]) != 0 {
			t.Fatalf("total %d: got %v want %v", k, got, want[k])
		}
	}
	for _, r := range rr {
		if r.s.phase != "closed" || r.current != nil || r.branchRows != nil || r.totals != nil {
			t.Fatal("three-owner row graph retained completed state")
		}
	}
}
