//go:build dsvert_p5_test

package mpc

// Draft-2 steps 25-26, 36-39: synthetic two-column guard.
// This fixed test compiler keeps information, its inverse, S and individual
// leverages inside the engine. Only the combined pass bit is released.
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
	return runGuardStart(t, owners, x, big.NewRat(1, 1), false)
}
func runGuardStart(t *testing.T, owners int, x [][2]int64, ratio *big.Rat, coverOnly bool, backend ...string) map[string]any {
	t.Helper()
	start := time.Now()
	n := len(x)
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
	rowShares, rowAlpha := chain.Convert(t, [][][]*big.Int{row})
	rows := chain.DealerTotalsForTest(t, rowShares, rowAlpha, pow2(120))
	result := runGuardMoments(t, owners, n, moments, rows, 0, new(big.Rat), new(big.Rat), ratio, coverOnly, backend...)
	result["chain"] = chain.Measurement()
	result["wall_seconds"] = time.Since(start).Seconds()
	return result
}

// Inputs are the step-11 dealer's C totals. The entry quantization is charged
// below; information and M are never reconstructed by an owner or client.
func runGuardMoments(t *testing.T, owners, n int, rawMoments, rawRows []*big.Int, fraction uint, weightError, squareError, ratio *big.Rat, coverOnly bool, backend ...string) map[string]any {
	t.Helper()
	start := time.Now()
	// Public row count sizes this synthetic compiler's numerical work. Keep
	// the original 96-row profile, increasing precision for larger moments.
	f := uint(48)
	if n > 96 {
		f += 4 * uint(new(big.Int).SetInt64(int64(n)).BitLen()-7)
	}
	// Divide weights by a public power of two c. I, row moments and fourth
	// moments are divided by c, c and c^2 respectively; M is multiplied by c.
	// Both h and S are therefore unchanged, with the same guard thresholds.
	normalization := big.NewInt(1)
	if n > 128 {
		for new(big.Int).Mul(normalization, big.NewInt(96)).Cmp(big.NewInt(int64(n))) < 0 {
			normalization.Lsh(normalization, 1)
		}
	}
	norm := new(big.Rat).SetInt(normalization)
	norm2 := new(big.Rat).Mul(norm, norm)
	weightError = new(big.Rat).Quo(weightError, norm)
	squareError = new(big.Rat).Quo(squareError, norm2)
	detUpper := pow2(16)
	const k = 5
	if len(rawMoments) != 8 || len(rawRows) != 3*n || ratio.Cmp(big.NewRat(1, 1)) < 0 {
		t.Fatal("guard shape or ratio")
	}
	moments, rows := make([]*big.Int, 8), make([]*big.Int, 3*n)
	for i, v := range rawMoments {
		z := new(big.Rat).SetFrac(v, pow2(fraction))
		if i < 3 {
			z.Quo(z, norm)
		} else {
			z.Quo(z, norm2)
		}
		moments[i] = roundRat(z, f)
	}
	for i, v := range rawRows {
		rows[i] = roundRat(new(big.Rat).Quo(new(big.Rat).SetFrac(v, pow2(fraction)), norm), f)
	}
	S := pow2(f)
	p := testPlan(owners)
	p.Family = "synthetic-fourth-moment-guard"
	p.MemoryBytes = 256 << 20
	p.Wires, p.Exits = nil, nil
	for i := 0; i < 8; i++ {
		p.Wires = append(p.Wires, Wire{Name: fmt.Sprint("moment", i), Op: "input", Owner: p.Owners[owners-1], Fraction: f, Bound: new(big.Int).Mul(big.NewInt(int64(4*n)), S).String()})
	}
	for i := 0; i < n; i++ {
		for j := 0; j < 3; j++ {
			p.Wires = append(p.Wires, Wire{Name: fmt.Sprintf("row%d/%d", i, j), Op: "input", Owner: p.Owners[owners-1], Fraction: f, Bound: new(big.Int).Mul(big.NewInt(2), S).String()})
		}
	}
	p.Wires = append(p.Wires, Wire{Name: "pass", Op: "input", Owner: p.Owners[owners-1], Bound: "1"})
	p.Releases = []string{"pass"}
	// This public declaration covers every internal integer width, including
	// the aggregate comparison (3f+64) plus its unchanged 64 mask bits.
	p.Wires = append(p.Wires, Wire{Name: "guard/internal-bound", Op: "input", Owner: p.Owners[owners-1], Fraction: 3 * f, Bound: pow2(3*f + 64).String()})
	graph := &numericGraph{fraction: f}
	in := graph.node(numericNode{op: "input", bound: exactBound(fixed.R(16, 1), new(big.Rat).SetInt(detUpper), f)})
	graph.output = graph.inverse(in, 18)
	internalBound := pow2(3*f + 64)
	for _, node := range graph.nodes {
		v := node.bound.IntegerBound()
		if v.Cmp(internalBound) > 0 {
			internalBound.Set(v)
		}
		if node.op == "cut" || node.op == "decompose" {
			v = pow2(node.k + 1)
			if v.Cmp(internalBound) > 0 {
				internalBound.Set(v)
			}
		}
	}
	p.Wires[len(p.Wires)-1].Bound = internalBound.String()

	var err error
	p, err = p.WithSizedField()
	if err != nil {
		t.Fatal(err)
	}
	backendName := "dealer"
	if len(backend) > 0 {
		backendName = backend[0]
	}
	if backendName != "dealer" && backendName != "MASCOT" {
		t.Fatal("guard preprocessing backend")
	}
	r := newCoxRunner(t, p, backendName, "")
	defer r.Close()
	determinant := new(big.Rat).SetFrac(new(big.Int).Sub(new(big.Int).Mul(moments[0], moments[2]), new(big.Int).Mul(moments[1], moments[1])), pow2(2*f))
	if determinant.Cmp(big.NewRat(17, 1)) < 0 || determinant.Cmp(new(big.Rat).Sub(new(big.Rat).SetInt(detUpper), big.NewRat(1, 1))) > 0 {
		t.Fatal("guard determinant outside declared fixture band")
	}
	for i, v := range moments {
		r.entry(t, fmt.Sprint("moment", i), v)
	}
	for i := 0; i < n; i++ {
		for j := 0; j < 3; j++ {
			r.entry(t, fmt.Sprintf("row%d/%d", i, j), rows[3*i+j])
		}
	}
	if err := graph.fits(p); err != nil {
		t.Fatal(err)
	}

	add := func(a, b *big.Rat) *big.Rat { return new(big.Rat).Add(a, b) }
	mul := func(a, b *big.Rat) *big.Rat { return new(big.Rat).Mul(a, b) }
	u := fixed.ULP(f)
	// |w|<=2 and |x_j|<=1. Include entry rounding, then determinant,
	// reciprocal and cofactor perturbations before bounding h and S upwards.
	dI := add(mul(big.NewRat(int64(n), 1), weightError), u)
	dD := add(add(mul(big.NewRat(int64(8*n), 1), dI), mul(big.NewRat(2, 1), mul(dI, dI))), u)
	if dD.Cmp(big.NewRat(1, 1)) >= 0 {
		t.Fatal("guard determinant enclosure")
	}
	inverseError := add(graph.bound(graph.output).Error(), mul(big.NewRat(1, 256), dD))
	dM := add(add(mul(add(big.NewRat(int64(2*n), 1), dI), inverseError), mul(big.NewRat(1, 16), dI)), u)
	B := big.NewRat(int64(n), 8)
	dw := add(weightError, u)
	dh := add(mul(big.NewRat(8, 1), dM), mul(mul(big.NewRat(4, 1), add(B, dM)), dw))
	d4 := add(mul(big.NewRat(int64(n), 1), squareError), u)
	ds := mul(big.NewRat(16, 1), add(mul(add(mul(mul(big.NewRat(2, 1), B), dM), mul(dM, dM)), big.NewRat(int64(4*n), 1)), mul(mul(add(B, dM), add(B, dM)), d4)))
	if ds.Cmp(big.NewRat(1, 1000)) >= 0 || dh.Cmp(big.NewRat(1, 1000)) >= 0 {
		t.Fatal("guard precision exceeds 1e-3")
	}
	ceilScaled := func(v *big.Rat, precision uint) *big.Int {
		a := mul(v, new(big.Rat).SetInt(pow2(precision)))
		q, rem := new(big.Int).QuoRem(a.Num(), a.Denom(), new(big.Int))
		if rem.Sign() != 0 {
			q.Add(q, big.NewInt(1))
		}
		return q
	}
	ratioNum := new(big.Int).Mul(ratio.Num(), ratio.Num())
	ratioDen := new(big.Int).Mul(ratio.Denom(), ratio.Denom())
	aggregateMargin := ceilScaled(mul(big.NewRat(k-1, 1), ds), 3*f)
	fallbackMargin := ceilScaled(mul(big.NewRat(k-1, 1), dh), 2*f)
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
		det, err := s.cut("guard/determinant", s.minus(detTerms[0], detTerms[1]), 2*f+32, f)
		if err != nil {
			return err
		}
		inv, err := graph.evaluate(s, "guard/inverse", det)
		if err != nil {
			return err
		}
		M, err := s.products("guard/cofactors", []value{m[2], s.times(m[1], big.NewInt(-1)), m[0]}, []value{inv, inv, inv})
		if err != nil {
			return err
		}
		for j := range M {
			M[j], err = s.cut(fmt.Sprintf("guard/M/%d", j), M[j], 2*f+32, f)
			if err != nil {
				return err
			}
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
		delta := s.minus(s.times(s.plus(s.times(S, big.NewInt(k-1)), s.public(aggregateMargin)), ratioNum), s.public(new(big.Int).Mul(pow2(3*f-2), ratioDen)))
		sufficient, err := s.ltzValue("guard/aggregate", delta, 3*f+64)
		if err != nil {
			return err
		}
		// A public coverage-only plan needs only the stronger aggregate test.
		// Otherwise the fixed fallback schedule reveals no rank or selected value.
		pass := sufficient
		if !coverOnly {
			largest := make([]value, k-1)
			for i := range largest {
				largest[i] = s.public(new(big.Int))
			}
			for i := 0; i < n; i++ {
				hterms, err := s.products(fmt.Sprintf("guard/h/%d", i), []value{M[0], s.times(M[1], big.NewInt(2)), M[2]}, []value{s.values[fmt.Sprintf("row%d/0", i)], s.values[fmt.Sprintf("row%d/1", i)], s.values[fmt.Sprintf("row%d/2", i)]})
				if err != nil {
					return err
				}
				current := s.plus(s.plus(hterms[0], hterms[1]), hterms[2])
				for j := range largest {
					id := fmt.Sprintf("guard/top/%d/%d", i, j)
					difference := s.minus(current, largest[j])
					greater, err := s.ltzValue(id, s.times(difference, big.NewInt(-1)), 2*f+32)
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
			fallback, err := s.ltzValue("guard/fallback", s.minus(total, s.public(pow2(2*f-1))), 2*f+32)
			if err != nil {
				return err
			}
			both, err := s.products("guard/pass", []value{sufficient}, []value{fallback})
			if err != nil {
				return err
			}
			pass = s.minus(s.plus(sufficient, fallback), both[0])
		}
		s.store("pass", pass)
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
	return map[string]any{"pass": bits[0], "released_bits": 1, "owners": owners, "n": n, "tau": "1/2", "k": k, "fraction": f, "weight_normalization": normalization.String(), "inverse_error": inverseError.RatString(), "S_error": ds.RatString(), "h_error": dh.RatString(), "M_released": false, "engine_peer_bytes": r.count.Bytes, "engine_rounds": r.count.Rounds, "wall_seconds": time.Since(start).Seconds(), "weight_ratio": ratio.RatString(), "covers_band": coverOnly, "preprocessing": backendName, "field_bits": r.sessions[0].field.prime.BitLen(), "production_release": false}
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
