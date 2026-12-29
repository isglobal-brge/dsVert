package main

import (
	"bytes"
	"path/filepath"
	"testing"
)

func federationFixture(t *testing.T, n int) ([]*federation, []hello, alignmentPlan, map[string]bool) {
	t.Helper()
	fs := []*federation{}
	hs := []hello{}
	plan := alignmentPlan{Purpose: "alignment", Open: "common-count"}
	trust := map[string]bool{}
	for i := 0; i < n; i++ {
		f, err := newFederation(filepath.Join(t.TempDir(), "service"), "test", "D", "id", "banana")
		if err != nil {
			t.Fatal(err)
		}
		fs = append(fs, f)
		hs = append(hs, f.self)
		plan.Members = append(plan.Members, member{f.self.Body.Key, "site", "D", "id"})
		key, _ := publicBytes(f.self.Body.Key)
		trust[string(key)] = true
	}
	return fs, hs, plan, trust
}
func TestFederationAuthenticatedDelivery(t *testing.T) {
	fs, hs, plan, trust := federationFixture(t, 3)
	for _, f := range fs {
		if err := f.bind(hs, plan, trust); err != nil {
			t.Fatal(err)
		}
	}
	for i, f := range fs {
		for j, g := range fs {
			if i == j {
				continue
			}
			p, err := f.seal(g.self.Body.Key, "confirm", []byte("ready"))
			if err != nil {
				t.Fatal(err)
			}
			b, err := g.open(f.self.Body.Key, "confirm", p)
			if err != nil || !bytes.Equal(b, []byte("ready")) {
				t.Fatal(err)
			}
		}
	}
}
func TestFederationLocalAdmissionAndSubset(t *testing.T) {
	fs, hs, plan, trust := federationFixture(t, 3)
	if err := fs[0].bind(hs, plan, map[string]bool{}); err == nil {
		t.Fatal("unconfigured server participated")
	}
	plan.Members = plan.Members[:2]
	for _, f := range fs[:2] {
		if err := f.bind(hs[:2], plan, trust); err != nil {
			t.Fatal("recognised subset", err)
		}
	}
}
