package main

import (
	"fmt"
	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"math/big"
	"testing"
)

func TestPackedColumnStream(t *testing.T) {
	for _, stride := range []int{1, 2, 8} {
		for _, rows := range []int{129, 4096, 8191, 8192, 8193} {
			t.Run(fmt.Sprint(rows), func(t *testing.T) {
				fs, hs, alignment, trust := federationFixture(t, 2)
				must := func(err error) {
					t.Helper()
					if err != nil {
						t.Fatal(err)
					}
				}
				for _, f := range fs {
					must(f.bind(hs, alignment, trust))
					f.ready = true
				}
				spec := crossSpec{Name: "packed", Owner: fs[0].self.Body.Key, Evaluator: fs[1].self.Body.Key,
					Rows: rows, Inputs: []string{"v", "x", "z"}, Totals: []crossTotal{{"one", []string{"w", "", "w"}}, {"two", []string{"x", "w", ""}}, {"zero", []string{"", "", ""}}}, Maximum: "100", Norm: fmt.Sprint(rows * 10000), Direct: true, Packing: stride}
				a := crossAdmission{Rows: rows, Columns: 3, Subset: 3, Tab: 3, GLM: .33, Variables: map[string]bool{"v": true, "w": true, "x": true, "z": true}}
				k, err := newCrossSession(fs[0], spec, a)
				must(err)
				defer k.close()
				e, err := newCrossSession(fs[1], spec, a)
				must(err)
				defer e.close()
				km, err := k.agreement()
				must(err)
				em, err := e.agreement()
				must(err)
				must(k.confirm(em))
				must(e.confirm(km))
				for lane := range k.profile.Params {
					message, err := k.keyPart(lane)
					must(err)
					must(e.acceptKeyPart(lane, message))
				}
				want := []*big.Int{new(big.Int), new(big.Int), new(big.Int)}
				for k.count < k.uploads() {
					spans := k.spans()
					last := spans[len(spans)-1]
					length := last.offset + last.length
					v := make([]*big.Int, length)
					w := map[string][]*big.Int{"w": make([]*big.Int, length), "x": make([]*big.Int, length)}
					for _, span := range spans {
						for j := 0; j < span.length; j++ {
							at := span.offset + j
							row := span.row + j
							v[at] = big.NewInt(int64((row+span.input)%19 - 9))
							w["w"][at] = big.NewInt(int64(row%11 - 5))
							w["x"][at] = big.NewInt(int64(row%7 - 3))
							for i, out := range spec.Totals {
								if name := out.Weights[span.input]; name != "" {
									want[i].Add(want[i], new(big.Int).Mul(v[at], w[name][at]))
								}
							}
						}
					}
					message, err := k.upload(v)
					must(err)
					must(e.add(message, w))
				}
				if len(k.norms) != 0 || len(e.norms) != 0 {
					t.Fatal("unfinished vector norm")
				}
				message, left, err := e.finish()
				must(err)
				right, alpha, err := k.share(message)
				must(err)
				got, err := xsum.Open(k.profile, k.plan, left, right, alpha, []*big.Int{k.bound, k.bound, k.bound})
				must(err)
				for i := range got {
					if got[i].Cmp(want[i]) != 0 {
						t.Fatal(got, want)
					}
				}
				if k.uploads() != (rows*3+8192/stride-1)/(8192/stride) {
					t.Fatal("packing did not fill the polynomial")
				}
			})
		}
	}
}

func TestPackedNormBoundary(t *testing.T) {
	s := &crossSession{spec: crossSpec{Rows: 9000}, maximum: big.NewInt(2), norm: big.NewInt(9000), norms: map[string]*big.Int{}}
	values := make([]*big.Int, 8192)
	for i := range values {
		values[i] = big.NewInt(1)
	}
	if err := s.checkSpan(values, crossSpan{length: 8192}, "v"); err != nil {
		t.Fatal(err)
	}
	tail := make([]*big.Int, 808)
	for i := range tail {
		tail[i] = big.NewInt(1)
	}
	tail[807] = big.NewInt(2)
	if err := s.checkSpan(tail, crossSpan{row: 8192, length: 808}, "v"); err == nil {
		t.Fatal("whole-column norm escaped packed boundary")
	}
}
