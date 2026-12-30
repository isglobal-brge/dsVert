package main

import (
	"math/big"
	"reflect"
	"testing"

	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
)

// forgeAdmission makes the helper play a client that rescales the check copy by the ratio it observes and raises the
// first count; the owner must refuse it.
var forgeAdmission bool

func admissionDirection(t *testing.T, fs []*federation, owner int, vectors [][]*big.Int, eligible []*big.Int) []*crossSession {
	t.Helper()
	labels := []string{"eligible", "category-0", "category-1"}
	spec := crossSpec{Name: []string{"admission-a", "admission-b"}[owner], Owner: fs[owner].self.Body.Key,
		Evaluator: fs[1-owner].self.Body.Key, Alignment: "aligned", Model: "one-model", Stage: "joint-admission",
		Rows: len(eligible), Fraction: 0, Maximum: "1", Norm: "48", Direct: true, Admission: true, Counts: labels, Root: "one-model"}
	for _, label := range labels {
		spec.Inputs = append(spec.Inputs, label, label+":beta")
	}
	for i, label := range spec.Inputs {
		weights := make([]string, len(spec.Inputs))
		weights[i] = "eligible"
		spec.Totals = append(spec.Totals, crossTotal{Name: label, Weights: weights})
	}
	a := crossAdmission{Rows: len(eligible), Columns: 3, Subset: 10, Tab: 2, GLM: .33, Variables: map[string]bool{}}
	for _, name := range spec.Inputs {
		a.Variables[name] = true
	}
	sessions := make([]*crossSession, 2)
	for i, f := range fs {
		s, err := newCrossSession(f, spec, a)
		if err != nil {
			t.Fatal(err)
		}
		sessions[i] = s
		t.Cleanup(s.close)
	}
	k, e := sessions[owner], sessions[1-owner]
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
	for lane := range k.profile.Params {
		message, err := k.keyPart(lane)
		if err != nil {
			t.Fatal(err)
		}
		if err = e.acceptKeyPart(lane, message); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < k.uploads(); i++ {
		var value []*big.Int
		if i < len(spec.Inputs) {
			value = vectors[i/2]
		}
		message, err := k.upload(value)
		if err != nil {
			t.Fatal(err)
		}
		if err = e.add(message, map[string][]*big.Int{"eligible": eligible}); err != nil {
			t.Fatal(err)
		}
	}
	message, left, err := e.finish()
	if err != nil {
		t.Fatal(err)
	}
	if e.evaluator == nil || e.batch != nil {
		t.Fatal("admission role state lost or completed accumulator retained")
	}
	right, alpha, err := k.share(message)
	if err != nil {
		t.Fatal(err)
	}
	residues, err := xsum.OpenResidues(k.profile, k.plan, left, right, alpha)
	if err != nil {
		t.Fatal(err)
	}
	km, err = k.checked(true)
	if err != nil {
		t.Fatal(err)
	}
	em, err = e.checked(true)
	if err != nil {
		t.Fatal(err)
	}
	if err = k.acknowledge(em); err != nil {
		t.Fatal(err)
	}
	if err = e.acknowledge(km); err != nil {
		t.Fatal(err)
	}
	if k.phase != "admission" || e.phase != "admission" {
		t.Fatal("ordinary acknowledgement bypassed admission")
	}
	if forgeAdmission {
		for lane, p := range k.profile.Params {
			q := new(big.Int).SetUint64(p.PlaintextModulus())
			m, tag := new(big.Int).SetUint64(residues[0][lane]), new(big.Int).SetUint64(residues[1][lane])
			inv := new(big.Int).ModInverse(m, q)
			if inv == nil {
				continue
			}
			ratio := new(big.Int).Mod(new(big.Int).Mul(tag, inv), q)
			forged := new(big.Int).Mod(new(big.Int).Add(m, big.NewInt(1)), q)
			residues[0][lane] = forged.Uint64()
			residues[1][lane] = new(big.Int).Mod(new(big.Int).Mul(ratio, forged), q).Uint64()
		}
	}
	message, err = k.verifyAdmission(residues)
	if err != nil {
		t.Fatal(err)
	}
	message, err = e.revealAdmission(message)
	if err != nil {
		t.Fatal(err)
	}
	message, err = k.unmaskAdmission(message)
	if forgeAdmission {
		if err == nil {
			t.Fatal("a count forged with the observed ratio was accepted")
		}
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	if err = e.receiveAdmission(message); err != nil {
		t.Fatal(err)
	}
	want := make([]int, len(vectors))
	for i, v := range vectors {
		for j, x := range v {
			want[i] += int(x.Int64() * eligible[j].Int64())
		}
	}
	if !reflect.DeepEqual(k.counts, want) || !reflect.DeepEqual(e.counts, want) {
		t.Fatalf("counts differ: %v %v %v", k.counts, e.counts, want)
	}
	km, err = k.finishAdmission()
	if err != nil {
		t.Fatal(err)
	}
	em, err = e.finishAdmission()
	if err != nil {
		t.Fatal(err)
	}
	if err = k.acknowledgeAdmission(em); err != nil {
		t.Fatal(err)
	}
	if err = e.acknowledgeAdmission(km); err != nil {
		t.Fatal(err)
	}
	if k.owner != nil || e.masks != nil {
		t.Fatal("completed admission retained native secrets")
	}
	return sessions
}

func TestJointAdmissionCountsAndDecision(t *testing.T) {
	for _, rule := range []string{"", "nfilter.subset", "nfilter.tab", "nfilter.glm"} {
		t.Run("rule-"+rule, func(t *testing.T) {
			fs, hs, plan, trust := federationFixture(t, 2)
			for _, f := range fs {
				if err := f.bind(hs, plan, trust); err != nil {
					t.Fatal(err)
				}
				f.ready = true
			}
			masks := make([][]*big.Int, 2)
			vectors := make([][][]*big.Int, 2)
			for site := 0; site < 2; site++ {
				masks[site] = make([]*big.Int, 48)
				vectors[site] = make([][]*big.Int, 3)
				for i := range vectors[site] {
					vectors[site][i] = make([]*big.Int, 48)
				}
				for row := 0; row < 48; row++ {
					m := int64(1)
					if row%(3+2*site) == 0 {
						m = 0
					}
					masks[site][row] = big.NewInt(m)
					vectors[site][0][row] = big.NewInt(m)
					for level := 0; level < 2; level++ {
						v := int64(0)
						if row%2 == level {
							v = m
						}
						vectors[site][level+1][row] = big.NewInt(v)
					}
				}
			}
			a := admissionDirection(t, fs, 0, vectors[0], masks[1])
			b := admissionDirection(t, fs, 1, vectors[1], masks[0])
			current := crossAdmission{Columns: 3, Subset: 10, Tab: 2, GLM: .33}
			settings := []crossAdmission{current, current}
			switch rule {
			case "nfilter.subset":
				settings[1].Subset = 27
			case "nfilter.tab":
				settings[1].Tab = 14
			case "nfilter.glm":
				settings[0].Columns = 9
				settings[1].Columns = 9
			}
			messages := make([]string, 2)
			for site := range fs {
				var err error
				messages[site], err = b[site].decideAdmission(a[site], settings[site])
				if err != nil {
					t.Fatal(err)
				}
			}
			for site := range fs {
				got, err := b[site].confirmAdmission(messages[1-site])
				if err != nil || got != rule || b[site].admitted != (rule == "") {
					t.Fatal(got, err)
				}
				if b[site].counts[0] != 26 {
					t.Fatal("wrong joint cohort")
				}
			}
			// Joint statistical work uses the admitted count, not the physical row count.
			spec := crossSpec{Name: "model", Owner: fs[0].self.Body.Key, Evaluator: fs[1].self.Body.Key,
				Stage: "joint-admitted", Root: "one-model", Alignment: "aligned", Rows: 48, Inputs: []string{"x"}, Totals: []crossTotal{{"total", []string{"x"}}}, Maximum: "1"}
			request := crossAdmission{Rows: 48, Columns: 3, Subset: 10, Tab: 2, GLM: .33, Variables: map[string]bool{"x": true}}
			if _, err := newCrossSession(fs[0], spec, request); err == nil {
				t.Fatal("joint model lacked an admitted cohort")
			}
			request.Eligible = 26
			request.Grant = "test-grant"
			crossJobs[request.Grant] = &crossJob{session: b[0]}
			t.Cleanup(func() { delete(crossJobs, request.Grant) })
			_, err := newCrossSession(fs[0], spec, request)
			if (rule == "" && err != nil) || (rule != "" && err == nil) {
				t.Fatal("wrong model admission decision", rule, err)
			}
		})
	}
}

func TestJointAdmissionRefusesRatioForgery(t *testing.T) {
	fs, hs, plan, trust := federationFixture(t, 2)
	for _, f := range fs {
		if err := f.bind(hs, plan, trust); err != nil {
			t.Fatal(err)
		}
		f.ready = true
	}
	eligible, vectors := make([]*big.Int, 48), make([][]*big.Int, 3)
	for i := range vectors {
		vectors[i] = make([]*big.Int, 48)
	}
	for row := 0; row < 48; row++ {
		eligible[row] = big.NewInt(int64(1 - row%5/4))
		for i := range vectors {
			vectors[i][row] = big.NewInt(int64((row + i) % 2))
		}
	}
	forgeAdmission = true
	defer func() { forgeAdmission = false }()
	admissionDirection(t, fs, 0, vectors, eligible)
}
