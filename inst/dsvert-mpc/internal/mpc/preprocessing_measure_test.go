//go:build dsvert_p5_test

package mpc

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"testing"
	"time"
)

// Measure completed checked material, including base OTs, authentication,
// bitness, sacrifice and final checks. Random output opens only validate this
// fixture and are recorded separately from generation.
func TestPreprocessingCostFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_PREP_OUTPUT")
	if path == "" {
		t.Skip("explicit complete preprocessing measurement")
	}
	owners, _ := strconv.Atoi(os.Getenv("DSVERT_P5_PREP_OWNERS"))
	count, _ := strconv.Atoi(os.Getenv("DSVERT_P5_PREP_COUNT"))
	batch, _ := strconv.Atoi(os.Getenv("DSVERT_P5_PREP_BATCH"))
	kind := os.Getenv("DSVERT_P5_PREP_KIND")
	if owners < 2 || owners > 3 || count < 1 || batch < 1 || count%batch != 0 || (kind != "dabit" && kind != "dabit-pool" && kind != "triple") {
		t.Fatal("preprocessing fixture shape")
	}
	p := testPlan(owners)
	p.MemoryBytes = 256 << 20
	p.Prime = new(big.Int).Sub(pow2(128), big.NewInt(159)).String()
	r := newCoxRunner(t, p, "mascot", "")
	start := time.Now()
	db := make([][]daBit, owners)
	tr := make([][][3]LocalMaterial, owners)
	r.run(t, func(o int, s *Session) error {
		m := s.online.backend.(*mascot)
		for i := 0; i < count; i += batch {
			if kind == "dabit" || kind == "dabit-pool" {
				var v []daBit
				var e error
				if kind == "dabit-pool" {
					v, e = m.takeDaBits(fmt.Sprintf("measure/%d", i), batch)
				} else {
					v, e = m.checkedDaBits(fmt.Sprintf("measure/%d", i), batch)
				}
				if e != nil {
					return e
				}
				db[o] = append(db[o], v...)
			} else {
				ids := make([]string, batch)
				for j := range ids {
					ids[j] = fmt.Sprintf("measure/%d", i+j)
				}
				if e := m.PreprocessTriples(ids); e != nil {
					return e
				}
				for _, id := range ids {
					v, e := m.Triple(id)
					if e != nil {
						return e
					}
					tr[o] = append(tr[o], v)
				}
			}
		}
		return nil
	})
	generated := r.count
	seconds := time.Since(start).Seconds()
	r.run(t, func(o int, s *Session) error {
		m := s.online.backend.(*mascot)
		if e := m.begin("validate-preprocessing", 1); e != nil {
			return e
		}
		if kind == "dabit" || kind == "dabit-pool" {
			defer clearDaBits(db[o])
			a := make([]value, count)
			b := make([]binaryValue, count)
			for i, v := range db[o] {
				a[i] = v.a
				b[i] = v.b
			}
			av, e := m.s.open("random-daBits", a)
			if e != nil {
				return e
			}
			bv, e := m.binary.open(b)
			if e != nil {
				return e
			}
			if e = m.end(); e != nil {
				return e
			}
			for i, v := range av {
				if v.Cmp(big.NewInt(int64(bv[i]))) != 0 {
					return fmt.Errorf("random daBit correspondence differs")
				}
			}
		} else {
			a := make([]value, 3*count)
			for i, v := range tr[o] {
				for j := range v {
					var e error
					a[3*i+j], e = m.s.local(v[j])
					if e != nil {
						return e
					}
				}
			}
			v, e := m.s.open("random-triples", a)
			clearValues(a)
			if e != nil {
				return e
			}
			if e = m.end(); e != nil {
				return e
			}
			for i := 0; i < len(v); i += 3 {
				if m.s.field.mul(v[i], v[i+1]).Cmp(v[i+2]) != 0 {
					return fmt.Errorf("random triple correspondence differs")
				}
			}
			for _, v := range tr[o] {
				for _, x := range v {
					x.clear()
				}
			}
		}
		return nil
	})
	otName := measuredOT()
	result := map[string]any{"kind": kind, "owners": owners, "count": count, "batch": batch, "ot": otName, "generation_peer_bytes": generated.Bytes, "generation_rounds": generated.Rounds, "generation_seconds": seconds, "validation_peer_bytes": r.count.Bytes - generated.Bytes, "validation_rounds": r.count.Rounds - generated.Rounds, "whole_preprocessing": true, "checks_unchanged": true, "production_release": false}
	result["batched_random_bits"] = os.Getenv("DSVERT_P5_BIT_BATCH") == "1"
	data, e := json.MarshalIndent(result, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, data, 0600); e != nil {
		t.Fatal(e)
	}
}
