package main

import (
	"fmt"
	"math/big"
	"reflect"
	"testing"

	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
)

// forgeChainAdmission makes the helper play a client that raises the first count and rescales the first key holder's
// lane by the ratio it observes, as in the two-owner forgery test; that key holder must refuse it.
var forgeChainAdmission bool

type admissionOwner struct {
	labels  []string
	vectors map[string][]int64 // eligibility times each local indicator; "eligible" is the eligibility itself
}

// One counting owner's chain: route through every other owner in plan order, then the counting owner.
func admissionChain(t *testing.T, fs []*federation, owners []admissionOwner, last, rows int, settings crossAdmission) map[string]*chainSession {
	t.Helper()
	route := []int{}
	for i := range fs {
		if i != last {
			route = append(route, i)
		}
	}
	route = append(route, last)
	labels := owners[last].labels
	if last != 0 {
		labels = labels[1:]
	}
	spec := chainSpec{Name: fmt.Sprintf("admission-%d", last), Alignment: "aligned", Model: "plan", Rows: rows, Maximum: "1",
		Admission: &chainAdmissionSpec{Root: "root", Counts: labels}}
	a := settings
	a.Rows, a.Variables = rows, map[string]bool{"admission": true}
	for _, k := range route {
		spec.Route = append(spec.Route, fs[k].self.Body.Key)
		spec.Factors = append(spec.Factors, "admission")
	}
	for _, label := range labels {
		for lane := range route {
			spec.Totals = append(spec.Totals, admissionTotal(label, lane))
			a.Variables[admissionTotal(label, lane)] = true
		}
	}
	sessions := []*chainSession{}
	byKey := map[string]*chainSession{}
	for _, f := range fs {
		s, err := newChainSession(f, spec, a)
		chainRequire(t, err)
		sessions = append(sessions, s)
		byKey[f.self.Body.Key] = s
		t.Cleanup(s.close)
	}
	chainHandshake(t, sessions, byKey)
	lanes, N := len(route), sessions[0].profile.Params[0].N()
	slots := lanes*rows + 1
	slot := func(owner, block, i int, label string) *big.Int {
		j := block*N + i
		if j == slots-1 {
			if label == "" {
				return big.NewInt(1)
			}
			return big.NewInt(0)
		}
		if label == "" {
			return big.NewInt(owners[owner].vectors["eligible"][j%rows])
		}
		return big.NewInt(owners[owner].vectors[label][j%rows])
	}
	for block := 0; block < sessions[0].blocks(); block++ {
		size := min(N, slots-block*N)
		for stage := 1; stage < lanes; stage++ {
			from, to := byKey[spec.Route[stage-1]], byKey[spec.Route[stage]]
			values := make([]*big.Int, size)
			for i := range values {
				values[i] = slot(route[stage-1], block, i, "")
			}
			m, err := from.sendRow(values)
			chainRequire(t, err)
			chainRequire(t, to.receiveRow(m))
			if stage < lanes-1 {
				chainReleaseCheck(t, sessions, byKey)
			}
		}
		weights := make([][]*big.Int, len(spec.Totals))
		for o := range weights {
			label, lane := labels[o/lanes], o%lanes
			weights[o] = make([]*big.Int, size)
			for i := range weights[o] {
				weights[o][i] = slot(last, block, i, label)
				if j := block*N + i; j < slots-1 && j/rows != lane {
					weights[o][i] = big.NewInt(0)
				}
			}
		}
		chainRequire(t, byKey[spec.Route[lanes-1]].accumulate(weights))
		for _, s := range sessions {
			chainRequire(t, s.nextBlock())
		}
	}
	// Final release: the client opens masked residues only.
	evaluator := byKey[spec.Route[lanes-1]]
	messages, left, plan, err := evaluator.release()
	chainRequire(t, err)
	shares, alphas := map[string]xsum.Parts{}, map[string][]uint64{}
	for peer, m := range messages {
		shares[peer], alphas[peer], err = byKey[peer].share(m)
		chainRequire(t, err)
	}
	modulus := big.NewInt(1)
	for _, par := range evaluator.profile.Params {
		modulus.Mul(modulus, new(big.Int).SetUint64(par.PlaintextModulus()))
	}
	if len(evaluator.profile.Params) < 2 {
		t.Fatal("admission chain below two lanes")
	}
	bounds := make([]*big.Int, plan.Outputs)
	for i := range bounds {
		bounds[i] = new(big.Int).Rsh(modulus, 1)
	}
	values, err := xsum.OpenChain(evaluator.profile, plan, left, shares, alphas, bounds)
	chainRequire(t, err)
	moduli := evaluator.adm.moduli
	residues := make([][]uint64, len(values))
	for i, v := range values {
		for _, q := range moduli {
			residues[i] = append(residues[i], new(big.Int).Mod(v, new(big.Int).SetUint64(q)).Uint64())
		}
	}
	checked := map[string]map[string]string{}
	for _, s := range sessions {
		m, err := s.checked(true)
		chainRequire(t, err)
		checked[s.f.self.Body.Key] = m
	}
	for from, ms := range checked {
		for to, m := range ms {
			chainRequire(t, byKey[to].acknowledge(from, m))
		}
	}
	for _, s := range sessions {
		if s.phase != "admission" || s.own != nil || s.keys != nil || len(s.profile.Params) != 0 {
			t.Fatal("admission chain kept its keys or skipped the admission phase")
		}
	}
	for stage, k := range route[:lanes-1] {
		holder := byKey[fs[k].self.Body.Key]
		relayed := [][]uint64{}
		for c := range labels {
			main, own := append([]uint64(nil), residues[c*lanes]...), append([]uint64(nil), residues[c*lanes+stage+1]...)
			if forgeChainAdmission && stage == 0 && c == 0 {
				for l, q := range moduli {
					m, tag := new(big.Int).SetUint64(main[l]), new(big.Int).SetUint64(own[l])
					qq := new(big.Int).SetUint64(q)
					if inv := new(big.Int).ModInverse(m, qq); inv != nil {
						ratio := new(big.Int).Mod(new(big.Int).Mul(tag, inv), qq)
						forged := new(big.Int).Mod(new(big.Int).Add(m, big.NewInt(1)), qq)
						main[l], own[l] = forged.Uint64(), new(big.Int).Mod(new(big.Int).Mul(ratio, forged), qq).Uint64()
					}
				}
			}
			relayed = append(relayed, main, own)
		}
		ack, err := holder.admissionValues(relayed)
		chainRequire(t, err)
		masks, err := evaluator.admissionMasks(holder.f.self.Body.Key, ack[evaluator.f.self.Body.Key])
		chainRequire(t, err)
		reports, err := holder.admissionVerify(masks[holder.f.self.Body.Key])
		if forgeChainAdmission {
			if err == nil {
				t.Fatal("a count forged with the observed ratio was accepted")
			}
			return nil
		}
		chainRequire(t, err)
		for peer, m := range reports {
			chainRequire(t, byKey[peer].admissionCounts(holder.f.self.Body.Key, m))
		}
	}
	want := make([]int, len(labels))
	for c, label := range labels {
		for i := 0; i < rows; i++ {
			v := owners[last].vectors[label][i]
			for _, k := range route[:lanes-1] {
				v *= owners[k].vectors["eligible"][i]
			}
			want[c] += int(v)
		}
	}
	for _, s := range sessions {
		if s.phase != "admission-complete" || !reflect.DeepEqual(s.adm.counts, want) || s.adm.masked != nil {
			t.Fatalf("admission counts differ: %v %v", s.adm.counts, want)
		}
	}
	return byKey
}

func admissionFixture(t *testing.T, owners, rows int) ([]*federation, []admissionOwner) {
	fs, hs, plan, trust := federationFixture(t, owners)
	data := make([]admissionOwner, owners)
	for o, f := range fs {
		chainRequire(t, f.bind(hs, plan, trust))
		f.ready = true
		t.Cleanup(f.closeChainKeys)
		eligible := make([]int64, rows)
		data[o] = admissionOwner{labels: []string{"eligible"}, vectors: map[string][]int64{"eligible": eligible}}
		for i := range eligible {
			if i%(3+2*o) != 0 {
				eligible[i] = 1
			}
		}
		for level := 0; level < 2; level++ {
			label := fmt.Sprintf("e%d:%d", o+1, level+1)
			v := make([]int64, rows)
			for i := range v {
				if (i+o)%2 == level {
					v[i] = eligible[i]
				}
			}
			data[o].labels = append(data[o].labels, label)
			data[o].vectors[label] = v
		}
	}
	return fs, data
}

func TestMultiOwnerAdmission(t *testing.T) {
	for _, c := range []struct{ owners, rows int }{{3, 48}, {3, 3000}, {5, 48}} {
		for _, rule := range []string{"", "nfilter.subset", "nfilter.tab", "nfilter.glm"} {
			if (c.rows > 48 || c.owners > 3) && rule != "" {
				continue
			}
			t.Run(fmt.Sprintf("%d/%d/rule-%s", c.owners, c.rows, rule), func(t *testing.T) {
				fs, owners := admissionFixture(t, c.owners, c.rows)
				settings := make([]crossAdmission, c.owners)
				for i := range settings {
					settings[i] = crossAdmission{Columns: 3, Subset: 10, Tab: 2, GLM: .33}
				}
				chains := make([]map[string]*chainSession, c.owners)
				for last := range fs {
					chains[last] = admissionChain(t, fs, owners, last, c.rows, settings[last])
				}
				n := 0
				for i := 0; i < c.rows; i++ {
					v := 1
					for _, o := range owners {
						v *= int(o.vectors["eligible"][i])
					}
					n += v
				}
				switch rule {
				case "nfilter.subset":
					settings[c.owners-1].Subset = n + 1
				case "nfilter.tab":
					settings[1].Tab = n
				case "nfilter.glm":
					for i := range settings {
						settings[i].Columns = n
					}
				}
				decisions := map[string]map[string]string{}
				for site, f := range fs {
					key := f.self.Body.Key
					others := []*chainSession{}
					for last := 1; last < c.owners; last++ {
						others = append(others, chains[last][key])
					}
					m, err := chains[0][key].admissionDecide(others, settings[site])
					chainRequire(t, err)
					decisions[key] = m
				}
				for from, ms := range decisions {
					for to, m := range ms {
						chainRequire(t, chains[0][to].admissionConfirm(from, m))
					}
				}
				for _, f := range fs {
					d := chains[0][f.self.Body.Key].adm
					if !d.done || d.rule != rule || d.admitted != (rule == "") || d.eligible != n {
						t.Fatal("wrong multi-owner admission decision", d.rule, rule, d.eligible, n)
					}
				}
				// Model chains of a private cohort need the admitted grant, N and the agreed columns.
				spec := chainSpec{Name: "model", Alignment: "aligned", Model: "model-plan", Root: "root", Rows: c.rows, Maximum: "4", Totals: []string{"w"}}
				for _, f := range fs {
					spec.Route = append(spec.Route, f.self.Body.Key)
					spec.Factors = append(spec.Factors, "x")
				}
				request := crossAdmission{Rows: c.rows, Columns: settings[0].Columns, Subset: 10, Tab: 2, GLM: .33, Eligible: n, Variables: map[string]bool{"x": true, "w": true}}
				if _, err := newChainSession(fs[0], spec, request); err == nil {
					t.Fatal("joint model chain began without an admission grant")
				}
				request.Grant = "test-grant"
				chainJobs[request.Grant] = &chainJob{session: chains[0][fs[0].self.Body.Key]}
				t.Cleanup(func() { delete(chainJobs, request.Grant) })
				s, err := newChainSession(fs[0], spec, request)
				if (rule == "" && err != nil) || (rule != "" && err == nil) {
					t.Fatal("wrong grant decision", rule, err)
				}
				if s != nil {
					s.close()
				}
				if rule == "" {
					request.Eligible = n - 1
					if _, err := newChainSession(fs[0], spec, request); err == nil {
						t.Fatal("joint model chain accepted another cohort size")
					}
				}
			})
		}
	}
}

func TestMultiOwnerAdmissionRefusesRatioForgery(t *testing.T) {
	fs, owners := admissionFixture(t, 3, 48)
	forgeChainAdmission = true
	defer func() { forgeChainAdmission = false }()
	settings := crossAdmission{Columns: 3, Subset: 10, Tab: 2, GLM: .33}
	admissionChain(t, fs, owners, 2, 48, settings)
	// The refusing key holder locked the chain: no new chain may start with these owners.
	forgeChainAdmission = false
	spec := chainSpec{Name: "after", Alignment: "aligned", Model: "plan", Rows: 48, Maximum: "1", Totals: []string{"w"}}
	for _, f := range fs {
		spec.Route = append(spec.Route, f.self.Body.Key)
		spec.Factors = append(spec.Factors, "x")
	}
	a := crossAdmission{Rows: 48, Columns: 3, Subset: 10, Tab: 2, GLM: .33, Variables: map[string]bool{"x": true, "w": true}}
	if _, err := newChainSession(fs[0], spec, a); err == nil {
		t.Fatal("the refused admission left its chain unlocked")
	}
}
