package main

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

// Two owners keep the P-256 ring; three or more use PSImple (psimple_test.go).
func TestAlignmentAndSavedRows(t *testing.T) {
	fs, hs, plan, trust := federationFixture(t, 2)
	for i, f := range fs {
		if err := f.bind(hs, plan, trust); err != nil {
			t.Fatal(err)
		}
		f.ready = true
		ids := []string{}
		rows := []int{}
		for j := 1; j <= 20; j++ {
			ids = append(ids, fmt.Sprint(j+i))
			rows = append(rows, j)
		}
		d := sha256.Sum256(canonical(ids))
		f.match = &alignment{ids: ids, eligible: rows, fingerprint: d[:], minimum: 3}
	}
	// Process in the key-defined order used by the package.
	ordered := []*federation{}
	for _, key := range fs[0].keys() {
		for _, f := range fs {
			if f.self.Body.Key == key {
				ordered = append(ordered, f)
			}
		}
	}
	fs = ordered
	packets := make([]string, 2)
	for i, f := range fs {
		p, err := f.mask()
		if err != nil {
			t.Fatal(err)
		}
		packets[i] = p
	}
	for hop := 1; hop < 2; hop++ {
		for i, f := range fs {
			p, err := fs[(i+hop)%2].forward(f.self.Body.Key, hop, packets[i])
			if err != nil {
				t.Fatal(err)
			}
			packets[i] = p
		}
	}
	sets := map[string]string{}
	for i, f := range fs {
		p, err := f.finish(packets[i])
		if err != nil {
			t.Fatal(err)
		}
		if i > 0 {
			sets[f.self.Body.Key] = p
		}
	}
	common, err := fs[0].collect(sets)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs[1:] {
		b, err := f.open(fs[0].self.Body.Key, "intersection", common[f.self.Body.Key])
		if err != nil {
			t.Fatal(err)
		}
		if err = f.selectRows(b); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range fs {
		if len(f.match.rows) != 19 || f.match.id != fs[0].match.id {
			t.Fatal("wrong intersection")
		}
	}
	receipts := map[string]map[string]string{}
	for _, f := range fs {
		r, err := f.receipt("aligned", true)
		if err != nil {
			t.Fatal(err)
		}
		receipts[f.self.Body.Key] = r
	}
	for _, f := range fs {
		in := map[string]string{}
		for _, g := range fs {
			if g == f {
				continue
			}
			in[g.self.Body.Key] = receipts[g.self.Body.Key][f.self.Body.Key]
		}
		ok, err := f.acknowledge("aligned", in)
		if err != nil || !ok {
			t.Fatal(err)
		}
		ticket, err := f.ticket()
		if err != nil {
			t.Fatal(err)
		}
		copy := *f
		copy.match = &alignment{ids: make([]string, 20), fingerprint: f.match.fingerprint, minimum: 3}
		if !copy.restore(ticket) || len(copy.match.rows) != 19 {
			t.Fatal("saved row restoration")
		}
		if len(f.match.scalar) != 0 || len(f.match.tokens) != 0 {
			t.Fatal("matching state retained")
		}
	}
}
