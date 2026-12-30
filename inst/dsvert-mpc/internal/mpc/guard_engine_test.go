//go:build dsvert_p5_test

package mpc

// Draft-2 steps 25-26, 36-39: synthetic two-column, unit-weight guard.
// This fixed test compiler keeps information, its inverse, S and individual
// leverages inside the engine. The only released values are the two pass bits.
import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

func runGuardEngine(t *testing.T, owners int, x [][2]int64) map[string]any {
	t.Helper()
	start := time.Now()
	const f uint = 48
	const k = 5
	n := len(x)
	p := testPlan(owners)
	p.Prime = new(big.Int).Sub(pow2(521), big.NewInt(1)).String()
	p.Family = "synthetic-fourth-moment-guard"
	p.MemoryBytes = 256 << 20
	p.Wires, p.Exits = nil, nil
	for i := 0; i < 8; i++ {
		p.Wires = append(p.Wires, Wire{Name: fmt.Sprint("moment", i), Op: "input", Owner: p.Owners[owners-1], Bound: "65536"})
	}
	for i := range x {
		for j := 0; j < 3; j++ {
			p.Wires = append(p.Wires, Wire{Name: fmt.Sprintf("row%d/%d", i, j), Op: "input", Owner: p.Owners[owners-1], Bound: "1"})
		}
	}
	p.Wires = append(p.Wires, Wire{Name: "pass", Op: "input", Owner: p.Owners[owners-1], Bound: "1"})
	p.Releases = []string{"pass"}
	r := newCoxRunner(t, p, "dealer", "")
	chain := cross.NewSyntheticShares(t, owners, 1, pow2(120))
	powers := [][2]int{{2, 0}, {1, 1}, {0, 2}, {4, 0}, {3, 1}, {2, 2}, {1, 3}, {0, 4}}
	terms := make([][][]*big.Int, n)
	row := make([][]*big.Int, owners)
	for owner := range row {
		row[owner] = make([]*big.Int, 3*n)
	}
	for i, v := range x {
		if v[0] < -1 || v[0] > 1 || v[1] < -1 || v[1] > 1 {
			t.Fatal("guard fixture domain")
		}
		terms[i] = make([][]*big.Int, owners)
		for owner := range terms[i] {
			terms[i][owner] = make([]*big.Int, 8)
			for j, exponent := range powers {
				z := big.NewInt(1)
				if owner < 2 {
					z.Exp(big.NewInt(v[owner]), big.NewInt(int64(exponent[owner])), nil)
				}
				terms[i][owner][j] = z
				if j < 3 {
					row[owner][3*i+j] = new(big.Int).Set(z)
				}
			}
		}
	}
	shares, alpha := chain.Convert(t, terms)
	moments := chain.DealerTotalsForTest(t, shares, alpha, pow2(120))
	// The public fixture domain requires a determinant in [16,65536]. This is
	// a numerical range check at the test dealer, not a released determinant.
	determinant := new(big.Int).Sub(new(big.Int).Mul(moments[0], moments[2]), new(big.Int).Mul(moments[1], moments[1]))
	if determinant.Cmp(big.NewInt(16)) < 0 || determinant.Cmp(big.NewInt(65536)) > 0 {
		t.Fatal("guard determinant outside declared fixture band")
	}
	for i, v := range moments {
		r.entry(t, fmt.Sprint("moment", i), v)
	}
	rowShares, rowAlpha := chain.Convert(t, [][][]*big.Int{row})
	rows := chain.DealerTotalsForTest(t, rowShares, rowAlpha, pow2(120))
	for i := range x {
		for j := 0; j < 3; j++ {
			r.entry(t, fmt.Sprintf("row%d/%d", i, j), rows[3*i+j])
		}
	}
	graph := &numericGraph{fraction: f}
	in := graph.node(numericNode{op: "input", bound: exactBound(fixed.R(16, 1), fixed.R(65536, 1), f)})
	graph.output = graph.inverse(in, 18)
	if err := graph.fits(p); err != nil {
		t.Fatal(err)
	}
	// M entries multiply the inverse determinant by integer cofactors <=n.
	// |h error|<=4*n*inverse_error. Products in S are exact fixed-point
	// integers: |S error|<=n*(2*H*dh+dh^2), H<=4*n/16.
	inverseError := graph.bound(graph.output).Error()
	dh := new(big.Rat).Mul(big.NewRat(int64(4*n), 1), inverseError)
	hmax := big.NewRat(int64(n), 4)
	ds := new(big.Rat).Mul(big.NewRat(int64(n), 1), new(big.Rat).Add(new(big.Rat).Mul(new(big.Rat).Mul(big.NewRat(2, 1), hmax), dh), new(big.Rat).Mul(dh, dh)))
	if ds.Cmp(big.NewRat(1, 1000)) >= 0 || dh.Cmp(big.NewRat(1, 1000)) >= 0 {
		t.Fatal("guard precision exceeds 1e-3")
	}
	ceilScaled := func(v *big.Rat, precision uint) *big.Int {
		a := new(big.Rat).Mul(v, new(big.Rat).SetInt(pow2(precision)))
		q, rem := new(big.Int).QuoRem(a.Num(), a.Denom(), new(big.Int))
		if rem.Sign() != 0 {
			q.Add(q, big.NewInt(1))
		}
		return q
	}
	aggregateMargin := ceilScaled(new(big.Rat).Mul(big.NewRat(k-1, 1), ds), 2*f)
	fallbackMargin := ceilScaled(new(big.Rat).Mul(big.NewRat(k-1, 1), dh), f)
	got := make([][][]byte, owners)
	r.run(t, func(owner int, s *Session) error {
		if err := s.Begin("guard"); err != nil {
			return err
		}
		m := make([]value, 8)
		for i := range m {
			m[i] = s.values[fmt.Sprint("moment", i)]
		}
		detTerms, err := s.products("guard/determinant", []value{m[0], m[1]}, []value{m[2], m[1]})
		if err != nil {
			return err
		}
		det := s.times(s.minus(detTerms[0], detTerms[1]), pow2(f))
		inv, err := graph.evaluate(s, "guard/inverse", det)
		if err != nil {
			return err
		}
		M, err := s.products("guard/cofactors", []value{m[2], s.times(m[1], big.NewInt(-1)), m[0]}, []value{inv, inv, inv})
		if err != nil {
			return err
		}
		pairs, err := s.products("guard/M-products", []value{M[0], M[0], M[0], M[1], M[1], M[2]}, []value{M[0], M[1], M[2], M[1], M[2], M[2]})
		if err != nil {
			return err
		}
		coef := []value{pairs[0], s.times(pairs[1], big.NewInt(4)), s.plus(s.times(pairs[2], big.NewInt(2)), s.times(pairs[3], big.NewInt(4))), s.times(pairs[4], big.NewInt(4)), pairs[5]}
		contraction, err := s.products("guard/contraction", coef, m[3:])
		if err != nil {
			return err
		}
		S := s.public(new(big.Int))
		for _, v := range contraction {
			S = s.plus(S, v)
		}
		delta := s.minus(s.plus(s.times(S, big.NewInt(k-1)), s.public(aggregateMargin)), s.public(pow2(2*f-2)))
		sufficient, err := s.ltzValue("guard/aggregate", delta, 2*f+40)
		if err != nil {
			return err
		}
		// Always evaluate the fallback in this fixed fixture. Its branch-independent
		// schedule releases no intermediate outcome, rank, index, or selected value.
		largest := make([]value, k-1)
		for i := range largest {
			largest[i] = s.public(new(big.Int))
		}
		for i := range x {
			hterms, err := s.products(fmt.Sprintf("guard/h/%d", i), []value{M[0], s.times(M[1], big.NewInt(2)), M[2]}, []value{s.values[fmt.Sprintf("row%d/0", i)], s.values[fmt.Sprintf("row%d/1", i)], s.values[fmt.Sprintf("row%d/2", i)]})
			if err != nil {
				return err
			}
			current := s.plus(s.plus(hterms[0], hterms[1]), hterms[2])
			for j := range largest {
				id := fmt.Sprintf("guard/top/%d/%d", i, j)
				difference := s.minus(current, largest[j])
				greater, err := s.ltzValue(id, s.times(difference, big.NewInt(-1)), f+24)
				if err != nil {
					return err
				}
				chosen, err := s.products(id+"/select", []value{greater}, []value{difference})
				if err != nil {
					return err
				}
				largest[j] = s.plus(largest[j], chosen[0])
				current = s.minus(current, chosen[0])
			}
		}
		total := s.public(fallbackMargin)
		for _, v := range largest {
			total = s.plus(total, v)
		}
		fallback, err := s.ltzValue("guard/fallback", s.minus(total, s.public(pow2(f-1))), f+24)
		if err != nil {
			return err
		}
		both, err := s.products("guard/pass", []value{sufficient}, []value{fallback})
		if err != nil {
			return err
		}
		s.store("pass", s.minus(s.plus(sufficient, fallback), both[0]))
		if err = s.Check("guard"); err != nil {
			return err
		}
		got[owner], err = s.Release(p.Releases)
		return err
	})
	bits := make([]bool, 1)
	for j := range bits {
		total := new(big.Int)
		for i := range got {
			total = r.sessions[0].field.add(total, new(big.Int).SetBytes(got[i][j]))
		}
		if !total.IsInt64() || total.Int64() < 0 || total.Int64() > 1 {
			t.Fatal("guard bit")
		}
		bits[j] = total.Int64() == 1
	}
	return map[string]any{"pass": bits[0], "released_bits": 1, "owners": owners, "n": n, "tau": "1/2", "k": k, "fraction": f, "inverse_error": inverseError.RatString(), "S_error": ds.RatString(), "h_error": dh.RatString(), "M_released": false, "engine_peer_bytes": r.count.Bytes, "engine_rounds": r.count.Rounds, "chain": chain.Measurement(), "wall_seconds": time.Since(start).Seconds(), "preprocessing": "test dealer", "production_release": false}
}

func TestProtectedGuardFile(t *testing.T) {
	if os.Getenv("DSVERT_P5_GUARD_OUTPUT") == "" {
		t.Skip("explicit protected guard fixture")
	}
	result := map[string]any{}
	for _, owners := range []int{2, 3} {
		for _, name := range []string{"sufficient", "fallback", "refuse"} {
			n := 100
			if name == "fallback" {
				n = 40
			}
			if name == "refuse" {
				n = 20
			}
			x := make([][2]int64, n)
			for i := range x {
				x[i] = [2]int64{1, int64(2*(i%2) - 1)}
				if name == "refuse" {
					x[i] = [2]int64{1, 0}
					if i == n-1 {
						x[i][1] = 1
					}
				}
			}
			actual := runGuardEngine(t, owners, x)
			if actual["pass"] != (name != "refuse") {
				t.Fatal("protected guard differs from exact leverage fixture")
			}
			result[fmt.Sprintf("%s%d", name, owners)] = actual
		}
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(os.Getenv("DSVERT_P5_GUARD_OUTPUT"), encoded, 0600); err != nil {
		t.Fatal(err)
	}
}
