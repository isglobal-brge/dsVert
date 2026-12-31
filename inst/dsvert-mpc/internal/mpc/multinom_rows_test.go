//go:build dsvert_p5_test

package mpc

// Step-27 fallback, synthetic intercept-only fit. Class exponentials enter for
// every person; one protected reciprocal per person and pass. Public intercepts
// make the resulting class probabilities identical across rows, so information
// follows algebraically from the released aggregate probability sums.
import (
	"fmt"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
	"math"
	"math/big"
	"testing"
	"time"
)

func runMultiRows(t *testing.T, D multiData) map[string]any {
	t.Helper()
	start := time.Now()
	n, K := len(D.Y), D.Classes
	if e := multiRowsDesign(D); e != nil {
		t.Fatal(e)
	}
	if K < 4 || n == 0 || D.Owners < 2 || D.Owners > 3 {
		t.Fatal("row multinomial fixture shape")
	}
	for _, y := range D.Y {
		if y < 0 || y >= K {
			t.Fatal("row multinomial outcome")
		}
	}
	const f uint = 72
	const passes = 16
	S := pow2(f)
	bound := pow2(2*f + 64)
	chain := cross.NewSyntheticShares(t, D.Owners, 1, bound)
	publicOne := func(size int) []cross.LaneShare {
		v := make([][]*big.Int, D.Owners)
		for o := range v {
			v[o] = make([]*big.Int, size)
			for i := range v[o] {
				v[o][i] = new(big.Int)
				if o == D.Owners-1 {
					v[o][i].SetInt64(1)
				}
			}
		}
		return chain.IntegerFactors(v)
	}
	counts := make([]*big.Rat, K-1)
	for j := range counts {
		terms := make([][][]*big.Int, n)
		for i, y := range D.Y {
			terms[i] = make([][]*big.Int, D.Owners)
			for o := range terms[i] {
				z := big.NewInt(1)
				if o == D.Owners-1 && y != j+1 {
					z.SetInt64(0)
				}
				terms[i][o] = []*big.Int{z}
			}
		}
		v, a := chain.Convert(t, terms)
		label := fmt.Sprintf("counts/%d", j)
		counts[j] = new(big.Rat).SetInt(chain.Product(t, v, publicOne(1), a, bound, label, label))
	}
	graph := &numericGraph{fraction: f}
	input := graph.node(numericNode{op: "input", bound: exactBound(big.NewRat(int64(K), 2), big.NewRat(int64(2*K), 1), f)})
	graph.output = graph.inverse(input, 9)
	logGraph := &numericGraph{fraction: f}
	li := logGraph.node(numericNode{op: "input", bound: exactBound(big.NewRat(int64(K), 2), big.NewRat(int64(2*K), 1), f)})
	logGraph.output = glmmUnary(t, logGraph, li, "log")
	if graph.err != nil || logGraph.err != nil {
		t.Fatal(graph.err, logGraph.err)
	}
	plan := testPlan(D.Owners)
	plan.Wires = nil
	plan.Releases = nil
	plan.Exits = nil
	plan.Prime = new(big.Int).Sub(pow2(521), big.NewInt(1)).String()
	plan.MemoryBytes = 256 << 20
	plan.Family = "synthetic-row-multinomial-intercepts"
	name := func(pass, row, cls int) string { return fmt.Sprintf("pass%d/row%d/class%d", pass, row, cls) }
	for pass := 0; pass < passes; pass++ {
		for row := 0; row < n; row++ {
			for j := 1; j < K; j++ {
				plan.Wires = append(plan.Wires, Wire{Name: name(pass, row, j), Op: "input", Owner: plan.Owners[j%D.Owners], Fraction: f, Bound: new(big.Int).Mul(big.NewInt(2), S).String()})
			}
		}
		for _, kind := range []string{"A", "L"} {
			id := fmt.Sprintf("pass%d/%s", pass, kind)
			plan.Wires = append(plan.Wires, Wire{Name: id, Op: "input", Owner: plan.Owners[0], Fraction: f, Bound: pow2(f + 32).String()})
			plan.Releases = append(plan.Releases, id)
		}
	}
	if err := graph.fits(plan); err != nil {
		t.Fatal(err)
	}
	if err := logGraph.fits(plan); err != nil {
		t.Fatal(err)
	}
	runner := newCoxRunner(t, plan, "dealer", "")
	defer runner.Close()
	beta := make([]float64, K-1)
	var score []*big.Rat
	var info fixed.Matrix
	var objective *big.Rat
	invError := new(big.Rat).Add(graph.bound(graph.output).Error(), new(big.Rat).Mul(big.NewRat(int64(4*(K-1)), int64(K*K)), fixed.ULP(f)))
	rowError := new(big.Rat).Mul(big.NewRat(64, 1), new(big.Rat).Add(invError, fixed.ULP(f)))
	logError := new(big.Rat).Add(logGraph.bound(logGraph.output).Error(), new(big.Rat).Mul(big.NewRat(int64(2*(K-1)), int64(K)), fixed.ULP(f)))
	evaluate := func(pass int, final bool) {
		chain.ForgetUploads()
		exps := make([]*big.Int, K-1)
		term := make([][]*big.Int, D.Owners)
		for j, b := range beta {
			if math.Abs(b) > .5 {
				t.Fatal("multinomial intercept band")
			}
			exps[j] = coxExp(t, new(big.Rat).SetFloat64(b), f)
		}
		for o := range term {
			term[o] = make([]*big.Int, n*(K-1))
			for row := 0; row < n; row++ {
				for j, q := range exps {
					z := big.NewInt(1)
					if (j+1)%D.Owners == o {
						z.Set(q)
					}
					term[o][row*(K-1)+j] = z
				}
			}
		}
		shares, a := chain.Convert(t, [][][]*big.Int{term})
		entries := chain.DealerTotalsForTest(t, shares, a, bound)
		runner.run(t, func(_ int, s *Session) error { return s.Begin(fmt.Sprintf("pass%d", pass)) })
		for row := 0; row < n; row++ {
			for j := range exps {
				runner.entry(t, name(pass, row, j+1), entries[row*(K-1)+j])
			}
		}
		got := make([][][]byte, D.Owners)
		releases := []string{fmt.Sprintf("pass%d/A", pass)}
		if final {
			releases = append(releases, fmt.Sprintf("pass%d/L", pass))
		}
		runner.run(t, func(o int, s *Session) error {
			total := s.public(new(big.Int))
			ll := s.public(new(big.Int))
			for row := 0; row < n; row++ {
				den := s.public(S)
				for j := range exps {
					den = s.plus(den, s.values[name(pass, row, j+1)])
				}
				inv, e := graph.evaluate(s, fmt.Sprintf("p%d/r%d/inverse", pass, row), den)
				if e != nil {
					return e
				}
				total = s.plus(total, inv)
				if final {
					log, e := logGraph.evaluate(s, fmt.Sprintf("p%d/r%d/log", pass, row), den)
					if e != nil {
						return e
					}
					ll = s.plus(ll, log)
				}
			}
			s.store(releases[0], total)
			if final {
				s.store(releases[1], ll)
			}
			if e := s.Check(fmt.Sprintf("pass%d", pass)); e != nil {
				return e
			}
			var e error
			got[o], e = s.Release(releases)
			return e
		})
		reconstruct := func(index int) *big.Rat {
			sum := new(big.Int)
			field := runner.sessions[0].field
			for o := range got {
				sum = field.add(sum, new(big.Int).SetBytes(got[o][index]))
			}
			sum, _ = field.Signed(sum)
			return new(big.Rat).SetFrac(sum, S)
		}
		A := reconstruct(0)
		prob := make([]*big.Rat, K-1)
		score = make([]*big.Rat, K-1)
		info = make(fixed.Matrix, K-1)
		for j, q := range exps {
			prob[j] = new(big.Rat).Quo(new(big.Rat).Mul(new(big.Rat).SetFrac(q, S), A), big.NewRat(int64(n), 1))
			score[j] = new(big.Rat).Sub(counts[j], new(big.Rat).Mul(big.NewRat(int64(n), 1), prob[j]))
			info[j] = make([]*big.Rat, K-1)
		}
		for j := range info {
			for k := range info {
				v := new(big.Rat).Neg(prob[k])
				if j == k {
					v.Add(v, big.NewRat(1, 1))
				}
				info[j][k] = new(big.Rat).Mul(big.NewRat(int64(n), 1), new(big.Rat).Mul(prob[j], v))
			}
		}
		if final {
			objective = new(big.Rat).Neg(reconstruct(1))
			for j, b := range beta {
				objective.Add(objective, new(big.Rat).Mul(new(big.Rat).SetFloat64(b), counts[j]))
			}
		}
	}
	iteration := 0
	for {
		evaluate(iteration, false)
		residual := 0.0
		for _, v := range score {
			residual = math.Max(residual, math.Abs(toFloat(v)))
		}
		t.Logf("multinomial rows owners=%d pass=%d residual=%g", D.Owners, iteration, residual)
		if residual < 1e-12 {
			break
		}
		if iteration >= passes-2 {
			t.Fatal("row multinomial did not converge")
		}
		B := multiInverse(info)
		for j := range beta {
			for k := range beta {
				beta[j] += toFloat(B[j][k]) * toFloat(score[k])
			}
		}
		iteration++
	}
	evaluate(iteration+1, true)
	for _, b := range beta {
		if math.Abs(b)+1e-12 >= .5 {
			t.Fatal("certificate ball leaves exponential band")
		}
	}
	cert, se := multiCertificate(t, info, score, objective, logError, rowError, new(big.Rat).Mul(big.NewRat(4, 1), rowError), n)
	return map[string]any{"family": "multinomial", "classes": K, "owners": D.Owners, "n": n, "coefficients": beta, "se": se, "loglik": toFloat(objective), "certificate": cert, "chain": chain.Measurement(), "passes": iteration + 2, "engine_reciprocals": n * (iteration + 2), "engine_peer_bytes": runner.count.Bytes, "engine_rounds": runner.count.Rounds, "fraction": f, "production_release": false, "guard_integrated": false, "preprocessing": "dealer", "test_dealer_entry": true, "wall_seconds": time.Since(start).Seconds(), "scope": "synthetic intercept-only multinomial; general design and guard pending"}
}
