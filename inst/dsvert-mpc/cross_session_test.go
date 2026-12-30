package main

import (
	"math/big"
	"math/bits"
	"os"
	"reflect"
	"strings"
	"testing"

	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
)

func TestCrossNormAcrossBlocks(t *testing.T) {
	fs, hs, p, trust := federationFixture(t, 2)
	for _, f := range fs {
		if err := f.bind(hs, p, trust); err != nil {
			t.Fatal(err)
		}
		f.ready = true
	}
	spec := crossSpec{Name: "norm", Owner: fs[0].self.Body.Key, Evaluator: fs[1].self.Body.Key,
		Rows: 9000, Inputs: []string{"v"}, Totals: []crossTotal{{"vw", []string{"w"}}}, Maximum: "2", Norm: "9000"}
	admission := crossAdmission{Rows: 9000, Columns: 2, Subset: 3, Tab: 3, GLM: .33, Variables: map[string]bool{"v": true, "w": true}}
	s, err := newCrossSession(fs[0], spec, admission)
	if err != nil {
		t.Fatal(err)
	}
	if s.bound.Cmp(big.NewInt(9000)) != 0 {
		t.Fatal("wrong Cauchy bound")
	}
	values := make([]*big.Int, 8192)
	for i := range values {
		values[i] = big.NewInt(1)
	}
	if err = s.checkValues(values, "v"); err != nil {
		t.Fatal(err)
	}
	s.count = 1
	tail := make([]*big.Int, 808)
	for i := range tail {
		tail[i] = big.NewInt(1)
	}
	tail[0] = big.NewInt(2)
	if err = s.checkValues(tail, "v"); err == nil {
		t.Fatal("a block escaped the whole-vector norm check")
	}
}

func TestCrossAuthenticatedPrimitive(t *testing.T) {
	fs, hs, alignment, trust := federationFixture(t, 2)
	for _, f := range fs {
		if err := f.bind(hs, alignment, trust); err != nil {
			t.Fatal(err)
		}
		f.ready = true
	}
	spec := crossSpec{Name: "gram", Owner: fs[0].self.Body.Key, Evaluator: fs[1].self.Body.Key,
		Rows: 129, Inputs: []string{"v"}, Totals: []crossTotal{{"vw", []string{"w"}}, {"vx", []string{"x"}}}, Maximum: "100", Direct: true}
	admission := crossAdmission{Rows: 129, Columns: 3, Subset: 3, Tab: 3, GLM: .33, Variables: map[string]bool{"v": true, "w": true, "x": true}}
	bad := admission
	bad.Subset = 130
	if _, err := newCrossSession(fs[0], spec, bad); err == nil {
		t.Fatal("nfilter.subset was ignored")
	}
	bad = admission
	bad.Columns = 50
	if _, err := newCrossSession(fs[0], spec, bad); err == nil {
		t.Fatal("nfilter.glm was ignored")
	}
	bad = admission
	bad.BinaryCounts = [][2]int{{1, 128}}
	if _, err := newCrossSession(fs[0], spec, bad); err == nil {
		t.Fatal("nfilter.tab was ignored")
	}
	bad = admission
	bad.Variables = map[string]bool{}
	if _, err := newCrossSession(fs[0], spec, bad); err == nil {
		t.Fatal("unapproved input was accepted")
	}
	k, err := newCrossSession(fs[0], spec, admission)
	if err != nil {
		t.Fatal(err)
	}
	defer k.close()
	e, err := newCrossSession(fs[1], spec, admission)
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	km, err := k.agreement()
	if err != nil {
		t.Fatal(err)
	}
	em, err := e.agreement()
	if err != nil {
		t.Fatal(err)
	}
	if err = k.confirm(em); err != nil {
		t.Fatal(err)
	}
	if err = e.confirm(km); err != nil {
		t.Fatal(err)
	}
	var message string
	for lane := range k.profile.Params {
		message, err = k.keyPart(lane)
		if err != nil {
			t.Fatal(err)
		}
		if err = e.acceptKeyPart(lane, message); err != nil {
			t.Fatal(err)
		}
	}
	v, w, x := make([]*big.Int, 129), make([]*big.Int, 129), make([]*big.Int, 129)
	want := []*big.Int{new(big.Int), new(big.Int)}
	for i := range v {
		v[i] = big.NewInt(int64(i%13 - 6))
		w[i] = big.NewInt(int64(i%5 - 2))
		x[i] = big.NewInt(int64(i%7 - 3))
		want[0].Add(want[0], new(big.Int).Mul(v[i], w[i]))
		want[1].Add(want[1], new(big.Int).Mul(v[i], x[i]))
	}
	message, err = k.upload(v)
	if err != nil {
		t.Fatal(err)
	}
	if err = e.add(message, map[string][]*big.Int{"w": w, "x": x}); err != nil {
		t.Fatal(err)
	}
	message, left, err := e.finish()
	if err != nil {
		t.Fatal(err)
	}
	if e.batch != nil || e.evaluator != nil || e.phase != "check" || k.owner == nil {
		t.Fatal("finished arithmetic retained or release state discarded")
	}
	if _, _, err = k.share("client supplied c1"); err == nil {
		t.Fatal("unauthenticated share request accepted")
	}
	right, alpha, err := k.share(message)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = k.share(message); err == nil {
		t.Fatal("duplicate share request accepted")
	}
	got, err := xsum.Open(k.profile, k.plan, left, right, alpha, []*big.Int{k.bound, k.bound})
	if err != nil {
		t.Fatal(err)
	}
	for i := range got {
		if got[i].Cmp(want[i]) != 0 {
			t.Fatal(got, want)
		}
	}
	if _, err = k.checked(false); err == nil {
		t.Fatal("failed client verification accepted")
	}
	if _, err = e.checked(false); err == nil {
		t.Fatal("failed client verification accepted")
	}
	for _, s := range []*crossSession{k, e} {
		if len(s.profile.Params) != 0 || s.keyParts != nil || s.owner != nil || s.evaluator != nil {
			t.Fatal("closed cross-sum retained parameter or key state")
		}
	}
	newA, err := newFederation(fs[0].root, "after-failure", "D", "id", "banana")
	if err != nil {
		t.Fatal(err)
	}
	newB, err := newFederation(fs[1].root, "after-failure", "D", "id", "banana")
	if err != nil {
		t.Fatal(err)
	}
	for _, fresh := range []*federation{newA, newB} {
		if err = fresh.bind([]hello{newA.self, newB.self}, alignment, trust); err == nil || !strings.Contains(err.Error(), "locked") {
			t.Fatal("fresh federation ignored incident", err)
		}
	}
	for _, f := range fs {
		if _, err = newCrossSession(f, spec, admission); err == nil {
			t.Fatal("incident lockout ignored")
		}
		peer := spec.Owner
		if peer == f.self.Body.Key {
			peer = spec.Evaluator
		}
		b, err := os.ReadFile(incidentPath(f, peer))
		if err != nil || len(b) == 0 {
			t.Fatal("missing incident log", err)
		}
		if err = clearCrossIncident(f.root, peer, ""); err == nil {
			t.Fatal("undocumented administrative clearance")
		}
		if err = clearCrossIncident(f.root, peer, "synthetic functional test reviewed"); err != nil {
			t.Fatal(err)
		}
		if _, err = newCrossSession(f, spec, admission); err != nil {
			t.Fatal("documented clearance did not unlock pair", err)
		}
	}
}

func TestCrossCompletionNeedsBothAcknowledgements(t *testing.T) {
	fs, hs, p, trust := federationFixture(t, 2)
	for _, f := range fs {
		if err := f.bind(hs, p, trust); err != nil {
			t.Fatal(err)
		}
		f.ready = true
	}
	spec := crossSpec{Name: "completion", Owner: fs[0].self.Body.Key, Evaluator: fs[1].self.Body.Key, Rows: 40, Inputs: []string{"v"}, Totals: []crossTotal{{"vw", []string{"w"}}}, Maximum: "100"}
	admission := crossAdmission{Rows: 40, Columns: 2, Subset: 3, Tab: 3, GLM: .33, Variables: map[string]bool{"v": true, "w": true}}
	k, err := newCrossSession(fs[0], spec, admission)
	if err != nil {
		t.Fatal(err)
	}
	e, err := newCrossSession(fs[1], spec, admission)
	if err != nil {
		t.Fatal(err)
	}
	otherSpec := spec
	otherSpec.Name = "concurrent-completion"
	k2, err := newCrossSession(fs[0], otherSpec, admission)
	if err != nil {
		t.Fatal(err)
	}
	e2, err := newCrossSession(fs[1], otherSpec, admission)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*crossSession{k, e, k2, e2} {
		if err = s.record("verification pending"); err != nil {
			t.Fatal(err)
		}
		s.phase = "check"
	}
	km, err := k.checked(true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = newCrossSession(fs[0], spec, admission); err == nil {
		t.Fatal("pending check unlocked before peer acknowledgement")
	}
	em, err := e.checked(true)
	if err != nil {
		t.Fatal(err)
	}
	if err = k.acknowledge(em); err != nil {
		t.Fatal(err)
	}
	if err = e.acknowledge(km); err != nil {
		t.Fatal(err)
	}
	if _, err = newCrossSession(fs[0], spec, admission); err == nil {
		t.Fatal("one job cleared another job's pending check")
	}
	km, err = k2.checked(true)
	if err != nil {
		t.Fatal(err)
	}
	em, err = e2.checked(true)
	if err != nil {
		t.Fatal(err)
	}
	if err = k2.acknowledge(em); err != nil {
		t.Fatal(err)
	}
	if err = e2.acknowledge(km); err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if _, err = newCrossSession(f, spec, admission); err != nil {
			t.Fatal("completed check remained locked", err)
		}
	}
}

func TestCrossPairInWiderFederation(t *testing.T) {
	for _, n := range []int{3, 5, 10} {
		fs, hs, p, trust := federationFixture(t, n)
		for _, f := range fs {
			if err := f.bind(hs, p, trust); err != nil {
				t.Fatal(err)
			}
			f.ready = true
		}
		spec := crossSpec{Name: "pair", Owner: fs[1].self.Body.Key, Evaluator: fs[n-1].self.Body.Key,
			Rows: 100, Inputs: []string{"v"}, Totals: []crossTotal{{"vw", []string{"w"}}}, Maximum: "2", Direct: true}
		a := crossAdmission{Rows: 100, Columns: 3, Subset: 3, Tab: 3, GLM: .33, Variables: map[string]bool{"v": true, "w": true}}
		for _, i := range []int{1, n - 1} {
			s, err := newCrossSession(fs[i], spec, a)
			if err != nil {
				t.Fatal(err)
			}
			s.close()
		}
		if _, err := newCrossSession(fs[0], spec, a); err == nil {
			t.Fatal("An owner outside the pair was accepted")
		}
	}
}

// The worker channel carries numbers as doubles, and R's default conversion of
// a double to text is not an integer's digits for these values.
func TestCrossPublicMultipliersAreText(t *testing.T) {
	alpha := []uint64{500000000000000, 1000000000000001, 1692766208000001, 1<<51 - 1}
	want := []interface{}{"500000000000000", "1000000000000001", "1692766208000001", "2251799813685247"}
	frame, err := encodeBinaryFrame(map[string]interface{}{"alpha": crossPublicMultipliers(alpha)})
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeBinaryFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	fields, ok := got.(map[string]interface{})
	if !ok || !reflect.DeepEqual(fields["alpha"], want) {
		t.Fatal(got)
	}
}

// Integers up to 2^46 need three standard lanes or two wide ones. The whole
// authenticated session then runs over the wide ciphertext modulus.
func TestCrossWideLanes(t *testing.T) {
	fs, hs, alignment, trust := federationFixture(t, 2)
	for _, f := range fs {
		if err := f.bind(hs, alignment, trust); err != nil {
			t.Fatal(err)
		}
		f.ready = true
	}
	spec := crossSpec{Name: "wide", Owner: fs[0].self.Body.Key, Evaluator: fs[1].self.Body.Key,
		Rows: 129, Inputs: []string{"v"}, Totals: []crossTotal{{"vw", []string{"w"}}}, Maximum: "70368744177664", Direct: true}
	admission := crossAdmission{Rows: 129, Columns: 2, Subset: 3, Tab: 3, GLM: .33, Variables: map[string]bool{"v": true, "w": true}}
	k, err := newCrossSession(fs[0], spec, admission)
	if err != nil {
		t.Fatal(err)
	}
	defer k.close()
	e, err := newCrossSession(fs[1], spec, admission)
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	if len(k.profile.Params) != 2 || bits.Len64(k.profile.Params[0].PlaintextModulus()) != 53 || bits.Len64(k.profile.Params[0].Q()[0]) != 54 {
		t.Fatal("the session did not select two wide lanes")
	}
	km, err := k.agreement()
	if err != nil {
		t.Fatal(err)
	}
	em, err := e.agreement()
	if err != nil {
		t.Fatal(err)
	}
	if err = k.confirm(em); err != nil {
		t.Fatal(err)
	}
	if err = e.confirm(km); err != nil {
		t.Fatal(err)
	}
	var message string
	for lane := range k.profile.Params {
		message, err = k.keyPart(lane)
		if err != nil {
			t.Fatal(err)
		}
		if err = e.acceptKeyPart(lane, message); err != nil {
			t.Fatal(err)
		}
	}
	top := new(big.Int).Lsh(big.NewInt(1), 46)
	v, w, want := make([]*big.Int, 129), make([]*big.Int, 129), new(big.Int)
	for i := range v {
		v[i] = new(big.Int).Sub(top, big.NewInt(int64(i)))
		w[i] = new(big.Int).Sub(top, big.NewInt(int64(3*i)))
		if i%3 == 1 {
			v[i].Neg(v[i])
		}
		if i%5 == 2 {
			w[i].Neg(w[i])
		}
		want.Add(want, new(big.Int).Mul(v[i], w[i]))
	}
	message, err = k.upload(v)
	if err != nil {
		t.Fatal(err)
	}
	if err = e.add(message, map[string][]*big.Int{"w": w}); err != nil {
		t.Fatal(err)
	}
	message, left, err := e.finish()
	if err != nil {
		t.Fatal(err)
	}
	right, alpha, err := k.share(message)
	if err != nil {
		t.Fatal(err)
	}
	got, err := xsum.Open(k.profile, k.plan, left, right, alpha, []*big.Int{k.bound})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Cmp(want) != 0 {
		t.Fatal(got, want)
	}
}
