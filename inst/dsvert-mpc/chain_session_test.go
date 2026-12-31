package main

import (
	"fmt"
	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"math/big"
	"strings"
	"testing"
)

func chainRequire(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func chainFixture(t *testing.T, n, rows int, route []int) ([]*chainSession, map[string]*chainSession) {
	fs, hs, alignment, trust := federationFixture(t, n)
	spec := chainSpec{Name: "chain-functional", Alignment: "synthetic-alignment", Model: "complete-admitted-model", Rows: rows, Maximum: "4", Factors: make([]string, len(route)), Totals: []string{"w", "v"}}
	for i, k := range route {
		spec.Route = append(spec.Route, fs[k].self.Body.Key)
		spec.Factors[i] = "x"
	}
	sessions := []*chainSession{}
	byKey := map[string]*chainSession{}
	a := crossAdmission{Rows: rows, Columns: 2, Subset: 10, Tab: 3, GLM: .33, Variables: map[string]bool{"x": true, "w": true, "v": true}}
	for _, f := range fs {
		chainRequire(t, f.bind(hs, alignment, trust))
		f.ready = true
		t.Cleanup(f.closeChainKeys)
		s, err := newChainSession(f, spec, a)
		chainRequire(t, err)
		sessions = append(sessions, s)
		byKey[f.self.Body.Key] = s
		t.Cleanup(s.close)
	}
	chainHandshake(t, sessions, byKey)
	return sessions, byKey
}

func chainHandshake(t *testing.T, sessions []*chainSession, byKey map[string]*chainSession) map[string]map[string]string {
	agreements := map[string]map[string]string{}
	for _, s := range sessions {
		m, err := s.agreements()
		chainRequire(t, err)
		agreements[s.f.self.Body.Key] = m
	}
	for from, ms := range agreements {
		for to, m := range ms {
			chainRequire(t, byKey[to].confirm(from, m))
		}
	}

	keys := map[string]map[string]string{}
	lanes := 1
	if sessions[0].spec.Row != nil && sessions[0].spec.Row.Packed {
		lanes = len(sessions[0].profile.Params)
	}
	for lane := 0; lane < lanes; lane++ {
		for _, s := range sessions {
			m, err := s.keyMessages()
			chainRequire(t, err)
			keys[s.f.self.Body.Key] = m
		}
		for from, ms := range keys {
			for to, m := range ms {
				chainRequire(t, byKey[to].acceptKeys(from, m))
			}
		}
	}
	return keys
}
func chainReleaseCheck(t *testing.T, sessions []*chainSession, byKey map[string]*chainSession) []*big.Int {
	evaluator := byKey[sessions[0].spec.Route[sessions[0].stage]]
	messages, left, plan, err := evaluator.release()
	chainRequire(t, err)
	shares := map[string]xsum.Parts{}
	alphas := map[string][]uint64{}
	for peer, m := range messages {
		shares[peer], alphas[peer], err = byKey[peer].share(m)
		chainRequire(t, err)
	}
	bounds := make([]*big.Int, plan.Outputs)
	for i := range bounds {
		bounds[i] = evaluator.bound
	}
	totals, err := xsum.OpenChain(evaluator.profile, plan, left, shares, alphas, bounds)
	chainRequire(t, err)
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
	return totals
}
func TestAuthenticatedChain(t *testing.T) {
	for _, c := range []struct {
		owners, rows int
		route        []int
	}{{3, 20000, []int{0, 1, 2}}, {5, 129, []int{0, 1, 2, 3, 4}}, {2, 129, []int{0, 1, 0}}, {3, 129, []int{0, 1, 2, 1}}} {
		t.Run(fmt.Sprint(c.owners, "/", len(c.route)), func(t *testing.T) {
			ss, byKey := chainFixture(t, c.owners, c.rows, c.route)
			spec := ss[0].spec
			values := make([][]*big.Int, len(c.route))
			for j := range values {
				values[j] = make([]*big.Int, c.rows)
				for i := range values[j] {
					values[j][i] = big.NewInt(int64((i+j)%5 - 2))
				}
			}
			want := []*big.Int{new(big.Int), new(big.Int)}
			for i := 0; i < c.rows; i++ {
				v := big.NewInt(1)
				for j := 0; j < len(values)-1; j++ {
					v.Mul(v, values[j][i])
				}
				want[0].Add(want[0], new(big.Int).Mul(v, values[len(values)-1][i]))
				want[1].Add(want[1], v)
			}
			N := ss[0].profile.Params[0].N()
			blocks := ss[0].blocks()
			for block := 0; block < blocks; block++ {
				lo, hi := block*N, min((block+1)*N, c.rows)
				for stage := 1; stage < len(c.route); stage++ {
					from, to := byKey[spec.Route[stage-1]], byKey[spec.Route[stage]]
					m, err := from.sendRow(values[stage-1][lo:hi])
					chainRequire(t, err)
					chainRequire(t, to.receiveRow(m))
					if stage < len(c.route)-1 {
						if _, err = to.sendRow(values[stage][lo:hi]); err == nil {
							t.Fatal("unverified row was forwarded")
						}
					}
					var got []*big.Int
					if stage < len(c.route)-1 {
						got = chainReleaseCheck(t, ss, byKey)
					}
					if len(got) != 0 {
						t.Fatal("probe released a statistic")
					}
				}
				ones := make([]*big.Int, hi-lo)
				for i := range ones {
					ones[i] = big.NewInt(1)
				}
				chainRequire(t, byKey[spec.Route[len(spec.Route)-1]].accumulate([][]*big.Int{values[len(values)-1][lo:hi], ones}))
				for _, s := range ss {
					chainRequire(t, s.nextBlock())
				}
			}
			got := chainReleaseCheck(t, ss, byKey)
			for i := range got {
				if got[i].Cmp(want[i]) != 0 {
					t.Fatal("incorrect authorized chain total", i)
				}
			}
			for _, s := range ss {
				if s.phase != "closed" || s.own != nil || s.row != nil || s.keys != nil || len(s.profile.Params) != 0 {
					t.Fatal("chain retained secret or row state")
				}
			}
		})
	}
}

func TestChainInterruptedRelease(t *testing.T) {
	ss, byKey := chainFixture(t, 3, 129, []int{0, 1, 2})
	values := make([]*big.Int, 129)
	for i := range values {
		values[i] = big.NewInt(1)
	}
	from, to := byKey[ss[0].spec.Route[0]], byKey[ss[0].spec.Route[1]]
	message, err := from.sendRow(values)
	chainRequire(t, err)
	chainRequire(t, to.receiveRow(message))
	messages, _, _, err := to.release()
	chainRequire(t, err)
	_, _, err = from.share(messages[from.f.self.Body.Key])
	chainRequire(t, err)
	for _, s := range ss {
		s.close()
	}
	a := crossAdmission{Rows: 129, Columns: 2, Subset: 10, Tab: 3, GLM: .33, Variables: map[string]bool{"x": true, "w": true, "v": true}}
	for _, s := range []*chainSession{from, to} {
		spec := s.spec
		spec.Name = "next-model"
		if _, err := newChainSession(s.f, spec, a); err == nil {
			t.Fatal("interrupted release did not keep its participants locked")
		}
	}
}

func TestChainWorkerRetainsOutgoingKeyFrame(t *testing.T) {
	ss, byKey := chainFixture(t, 3, 129, []int{0, 1, 2})
	from, to := byKey[ss[0].spec.Route[0]], byKey[ss[0].spec.Route[1]]
	values := make([]*big.Int, 129)
	for i := range values {
		values[i] = big.NewInt(1)
	}
	message, err := from.sendRow(values)
	chainRequire(t, err)
	payload := strings.Repeat("x", 900000)
	job := "chain-frame-fixture"
	chainJobs[job] = &chainJob{session: to, output: map[string]string{"peer": payload}}
	t.Cleanup(func() { delete(chainJobs, job) })
	invoke := func(data map[string]interface{}) map[string]interface{} {
		frame, err := encodeBinaryFrame(map[string]interface{}{"command": "chain", "data": data})
		chainRequire(t, err)
		raw, failed := executeSessionRequest(frame)
		if failed {
			t.Fatal("worker request failed")
		}
		result, err := decodeBinaryFrame(raw)
		chainRequire(t, err)
		return result.(map[string]interface{})
	}
	invoke(map[string]interface{}{"Action": "receive", "Job": job, "Message": message})
	out := invoke(map[string]interface{}{"Action": "get", "Job": job, "Peer": "peer", "Number": 1})
	if out["value"] != payload[:786432] {
		t.Fatal("incoming work discarded an outgoing key frame")
	}
	// DSLite's row relay uses 960 KiB fragments, below its lexer boundary.
	fragment := strings.Repeat("x", 983040)
	invoke(map[string]interface{}{"Action": "put", "Job": job, "Number": 1, "Value": fragment})
	if chainJobs[job].inputBytes != len(fragment) {
		t.Fatal("worker did not retain the complete row relay fragment")
	}
	jobState := chainJobs[job]
	invoke(map[string]interface{}{"Action": "close", "Job": job})
	if jobState.input != nil || jobState.output != nil || len(jobState.session.profile.Params) != 0 {
		t.Fatal("closed worker retained a transfer or parameter tables")
	}
}

func TestChainKeysReusedAcrossJobs(t *testing.T) {
	ss, _ := chainFixture(t, 3, 129, []int{0, 1, 2})
	epochs := []*chainEpoch{}
	for _, s := range ss {
		epochs = append(epochs, s.epoch)
		s.close()
	}
	next := []*chainSession{}
	byKey := map[string]*chainSession{}
	admission := crossAdmission{Rows: 129, Columns: 2, Subset: 10, Tab: 3, GLM: .33, Variables: map[string]bool{"x": true, "w": true, "v": true}}
	for i, old := range ss {
		spec := old.spec
		spec.Name = old.spec.Name
		s, err := newChainSession(old.f, spec, admission)
		chainRequire(t, err)
		next = append(next, s)
		byKey[s.f.self.Body.Key] = s
		t.Cleanup(s.close)
		if epochs[i].refs != 0 {
			t.Fatal("closed job pins epoch")
		}
	}
	messages := chainHandshake(t, next, byKey)
	for i, s := range next {
		if s.epoch != epochs[i] {
			t.Fatal("live key epoch not reused")
		}
		if s.digest == ss[i].digest {
			t.Fatal("job seed domain was reused")
		}
		for _, message := range messages[s.f.self.Body.Key] {
			if len(message) > 1500 {
				t.Fatal("cached public key sent again")
			}
		}
	}
	values := make([]*big.Int, 129)
	for i := range values {
		values[i] = big.NewInt(1)
	}
	from, to, last := byKey[next[0].spec.Route[0]], byKey[next[0].spec.Route[1]], byKey[next[0].spec.Route[2]]
	message, err := from.sendRow(values)
	chainRequire(t, err)
	chainRequire(t, to.receiveRow(message))
	chainReleaseCheck(t, next, byKey)
	message, err = to.sendRow(values)
	chainRequire(t, err)
	chainRequire(t, last.receiveRow(message))
	chainRequire(t, last.accumulate([][]*big.Int{values, values}))
	for _, s := range next {
		chainRequire(t, s.nextBlock())
	}
	totals := chainReleaseCheck(t, next, byKey)
	for _, total := range totals {
		if total.Int64() != 129 {
			t.Fatal("cached-key total differs")
		}
	}
	for _, s := range next {
		s.f.closeChainKeys()
		if len(s.f.chainKeys) != 0 || s.f.ready {
			t.Fatal("federation retained epochs")
		}
	}
}

func TestChainOutputMemoryCheckedBeforeKeys(t *testing.T) {
	fs, hs, alignment, trust := federationFixture(t, 3)
	spec := chainSpec{Name: "large-output-tile", Alignment: "aligned", Model: "admitted-model", Rows: 129, Maximum: "4", Factors: []string{"x", "x", "x"}}
	admission := crossAdmission{Rows: 129, Columns: 2, Subset: 10, Tab: 3, GLM: .33, Variables: map[string]bool{"x": true}}
	for _, f := range fs {
		chainRequire(t, f.bind(hs, alignment, trust))
		f.ready = true
		spec.Route = append(spec.Route, f.self.Body.Key)
	}
	for i := 0; i < 2000; i++ {
		name := fmt.Sprint("total", i)
		spec.Totals = append(spec.Totals, name)
		admission.Variables[name] = true
	}
	if _, err := newChainSession(fs[0], spec, admission); err == nil || !strings.Contains(err.Error(), "resident budget") {
		t.Fatal("output working set was not checked before starting", err)
	}
	if len(fs[0].chainKeys) != 0 {
		t.Fatal("oversized job allocated private epoch keys")
	}
}

func TestChainKeysEvictInactiveProfile(t *testing.T) {
	previous, _ := chainFixture(t, 3, 129, []int{0, 1, 2})
	original := previous[0].spec
	epochs := make([]*chainEpoch, len(previous))
	for i, s := range previous {
		epochs[i] = s.epoch
		s.close()
	}
	admission := crossAdmission{Rows: 129, Columns: 2, Subset: 10, Tab: 3, GLM: .33, Variables: map[string]bool{"x": true, "w": true, "v": true}}
	for pass := 0; pass < 2; pass++ {
		spec := original
		if pass == 0 {
			spec.Name = "changed-profile"
			spec.Maximum = "1048576"
		}
		next := []*chainSession{}
		byKey := map[string]*chainSession{}
		for _, old := range previous {
			s, err := newChainSession(old.f, spec, admission)
			chainRequire(t, err)
			next = append(next, s)
			byKey[s.f.self.Body.Key] = s
			t.Cleanup(s.close)
		}
		messages := chainHandshake(t, next, byKey)
		for i, s := range next {
			if len(s.f.chainKeys) != 1 || s.epoch == epochs[i] {
				t.Fatal("inactive parameter profile remained cached")
			}
			for _, message := range messages[s.f.self.Body.Key] {
				if len(message) < 1500 {
					t.Fatal("evicted profile did not exchange new keys")
				}
			}
			epochs[i] = s.epoch
			s.close()
		}
		previous = next
	}
}
