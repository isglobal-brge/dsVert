//go:build dsvert_p5_test

package mpc

// Three-class intercept-only multinomial on the intersection of owner-local
// eligibility masks. The existing admission and influence inequalities reduce
// to integer comparisons here. Counts and M remain protected; no new threshold
// or production accepted case is introduced.
import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

type privateMultiData struct {
	Y           []int
	Eligibility [][]int64
	Owners      int
}

func runPrivateMultinomial(t *testing.T, d privateMultiData) map[string]any {
	start := time.Now()
	n := len(d.Y)
	if d.Owners < 2 || d.Owners > 3 || len(d.Eligibility) != d.Owners || n < 1 {
		t.Fatal("private multinomial shape")
	}
	for _, v := range d.Eligibility {
		if len(v) != n {
			t.Fatal("private eligibility shape")
		}
		for _, bit := range v {
			if bit != 0 && bit != 1 {
				t.Fatal("private eligibility bit")
			}
		}
	}
	for _, y := range d.Y {
		if y < 0 || y >= 3 {
			t.Fatal("private multinomial class")
		}
	}
	p := testPlan(d.Owners)
	p.Family = "private-intercept-multinomial"
	p.MemoryBytes = 256 << 20
	p.Wires = nil
	p.Exits = nil
	p.Releases = []string{"admission", "final-guard"}
	p.Prime = new(big.Int).Sub(pow2(1279), big.NewInt(1)).String()
	for j := 0; j < 4; j++ {
		p.Wires = append(p.Wires, Wire{Name: fmt.Sprintf("count%d", j), Op: "input", Owner: p.Owners[d.Owners-1], Bound: fmt.Sprint(n)})
	}
	for _, name := range p.Releases {
		p.Wires = append(p.Wires, Wire{Name: name, Op: "input", Owner: p.Owners[0], Bound: "1"})
	}
	for j := 0; j < 5; j++ {
		name := fmt.Sprintf("fit%d", j)
		p.Wires = append(p.Wires, Wire{Name: name, Op: "input", Owner: p.Owners[0], Fraction: laplaceFraction, Bound: pow2(laplaceFraction + 40).String()})
		p.Releases = append(p.Releases, name)
	}
	p.Wires = append(p.Wires, Wire{Name: "internal", Op: "input", Owner: p.Owners[0], Bound: pow2(4*laplaceFraction + 96).String()})
	var e error
	p, e = p.WithSizedField()
	if e != nil {
		t.Fatal(e)
	}
	r := newCoxRunner(t, p, "dealer", "")
	chain := cross.NewSyntheticShares(t, d.Owners, n, pow2(64))
	terms := make([][][]*big.Int, n)
	for i, y := range d.Y {
		terms[i] = make([][]*big.Int, d.Owners)
		for o := range terms[i] {
			terms[i][o] = make([]*big.Int, 4)
			for j := range terms[i][o] {
				bit := d.Eligibility[o][i]
				if o == d.Owners-1 && j < 3 && y != j {
					bit = 0
				}
				terms[i][o][j] = big.NewInt(bit)
			}
		}
	}
	shares, alpha := chain.Convert(t, terms)
	counts := chain.DealerTotalsForTest(t, shares, alpha, pow2(64))
	for j, c := range counts {
		r.entry(t, fmt.Sprintf("count%d", j), c)
	}
	// The same protected count values drive admission, the guard and the fit.
	// With identical intercept design and class weights at every eligible row,
	// I=N*W and each person's block leverage trace is d/N, d=2. Therefore
	// S=d*d/N and (k-1)*S<tau^2 is exactly N>64 for k=5,tau=1/2.
	// This is a conservative person-level aggregate guard; no class is treated
	// as a separate person. Its value is invariant across all fitted logits.
	guard := func(label, output string, admission bool) bool {
		got := make([][][]byte, d.Owners)
		r.run(t, func(o int, s *Session) error {
			if e := s.Begin(label); e != nil {
				return e
			}
			width := uint(big.NewInt(int64(max(n, 64))).BitLen() + 3)
			pass, e := s.ltzValue(label+"/influence", s.minus(s.public(big.NewInt(64)), s.values["count3"]), width)
			if e != nil {
				return e
			}
			if admission {
				for j := 0; j < 4; j++ {
					// nfilter.tab=5, nfilter.subset=5, nfilter.glm=3 with two parameters.
					minimum := int64(5)
					if j == 3 {
						minimum = 6
					}
					fail, e := s.ltzValue(fmt.Sprintf("%s/count%d", label, j), s.minus(s.values[fmt.Sprintf("count%d", j)], s.public(big.NewInt(minimum))), width)
					if e != nil {
						return e
					}
					product, e := s.products(fmt.Sprintf("%s/and%d", label, j), []value{pass}, []value{s.minus(s.public(big.NewInt(1)), fail)})
					if e != nil {
						return e
					}
					pass = product[0]
				}
			}
			s.store(output, pass)
			if e = s.Check(label); e != nil {
				return e
			}
			got[o], e = s.Release([]string{output})
			return e
		})
		bit := new(big.Int)
		for o := range got {
			bit.Add(bit, new(big.Int).SetBytes(got[o][0]))
		}
		bit.Mod(bit, r.sessions[0].field.prime)
		if !bit.IsInt64() || bit.Int64() < 0 || bit.Int64() > 1 {
			t.Fatal("private admission bit")
		}
		return bit.Int64() == 1
	}
	admission := guard("admit-and-start-guard", "admission", true)
	base := map[string]any{"family": "multinomial-private-intercept", "classes": 3, "owners": d.Owners, "aligned_rows": n, "admitted": admission, "production_release": false, "test_dealer_entry": true, "preprocessing": "dealer", "guard_integrated": true, "released_group_values": false, "admission_released_bits": 1, "guard_k": 5, "guard_tau": "1/2", "guard_S": "4/N", "M_released": false}
	if !admission {
		base["chain"] = chain.Measurement()
		base["engine_peer_bytes"] = r.count.Bytes
		base["engine_rounds"] = r.count.Rounds
		return base
	}
	g := &numericGraph{fraction: laplaceFraction}
	pub := func(x *big.Rat) int { return g.public(x, g.fraction) }
	mul := func(a, b int) int { return laplaceCompress(g, g.product(a, b)) }
	c := make([]int, 3)
	logs := make([]int, 3)
	inverses := make([]int, 3)
	N := pub(new(big.Rat))
	for j := range c {
		input := g.node(numericNode{op: "input", a: j, bound: exactBound(big.NewRat(5, 1), big.NewRat(int64(n), 1), 0)})
		c[j] = g.mul(input, pub(big.NewRat(1, 1)))
		N = g.add(N, c[j])
		logs[j] = laplaceUnary(t, g, c[j], "log")
		inverses[j] = g.inverse(c[j], 12)
	}
	// The count sum is the eligible population and at most aligned n.
	N = pqlRebound(g, N, big.NewRat(65, 1), big.NewRat(int64(n), 1))
	logN := laplaceUnary(t, g, N, "log")
	ll := pub(new(big.Rat))
	for j := range c {
		ll = g.add(ll, mul(c[j], g.sub(logs[j], logN)))
	}
	outputs := []int{g.sub(logs[1], logs[0]), g.sub(logs[2], logs[0]), g.add(inverses[0], inverses[1]), g.add(inverses[0], inverses[2]), ll}
	if e = g.fits(p); e != nil {
		t.Fatal(e)
	}
	// The final guard runs before the final numerical release, on the same
	// immutable entered counts. It covers every intercept-only iterate exactly.
	if !guard("final-guard", "final-guard", false) {
		t.Fatal("private final guard changed")
	}
	got := make([][][]byte, d.Owners)
	names := p.Releases[2:]
	r.run(t, func(o int, s *Session) error {
		if e := s.Begin("fit"); e != nil {
			return e
		}
		v, e := g.evaluateInputs(s, "multinomial-fit", []value{s.values["count0"], s.values["count1"], s.values["count2"]}, outputs)
		if e != nil {
			return e
		}
		for j, name := range names {
			s.store(name, v[j])
		}
		if e = s.Check("fit"); e != nil {
			return e
		}
		got[o], e = s.Release(names)
		return e
	})
	values := make([]*big.Rat, 5)
	for j := range values {
		z := new(big.Int)
		for o := range got {
			z.Add(z, new(big.Int).SetBytes(got[o][j]))
		}
		z.Mod(z, r.sessions[0].field.prime)
		if z.Cmp(new(big.Int).Rsh(new(big.Int).Set(r.sessions[0].field.prime), 1)) > 0 {
			z.Sub(z, r.sessions[0].field.prime)
		}
		values[j] = new(big.Rat).SetFrac(z, pow2(laplaceFraction))
	}
	coefficientError, seError := new(big.Rat), new(big.Rat)
	coefficients, ses := make([]float64, 2), make([]float64, 2)
	for j := range coefficients {
		coefficients[j] = toFloat(values[j])
		err := new(big.Rat).Add(g.bound(outputs[j]).Error(), new(big.Rat).Abs(new(big.Rat).Sub(values[j], new(big.Rat).SetFloat64(coefficients[j]))))
		if err.Cmp(coefficientError) > 0 {
			coefficientError.Set(err)
		}
		ses[j] = math.Sqrt(toFloat(values[j+2]))
		z := new(big.Rat).SetFloat64(ses[j])
		err = new(big.Rat).Quo(new(big.Rat).Add(g.bound(outputs[j+2]).Error(), new(big.Rat).Abs(new(big.Rat).Sub(new(big.Rat).Mul(z, z), values[j+2]))), z)
		if err.Cmp(seError) > 0 {
			seError.Set(err)
		}
	}
	objectiveError := new(big.Rat).Add(g.bound(ll).Error(), new(big.Rat).Abs(new(big.Rat).Sub(values[4], new(big.Rat).SetFloat64(toFloat(values[4])))))
	components := map[string]fixed.ErrorComponent{}
	for _, name := range []string{"input-quantization", "local-factor-evaluation", "chain-reduction", "mpc-arithmetic", "approximation", "solver-conditioning", "release-conversion"} {
		components[name] = fixed.ErrorComponent{Coefficient: new(big.Rat), StandardError: new(big.Rat), Objective: new(big.Rat)}
	}
	components["mpc-arithmetic"] = fixed.ErrorComponent{Coefficient: coefficientError, StandardError: seError, Objective: objectiveError}
	cert, e := fixed.Assemble(components, new(big.Rat).Abs(values[4]))
	if e != nil || !cert.Complete || !cert.Pass {
		t.Fatal("private multinomial certificate", e, cert)
	}
	base["coefficients"], base["se"], base["loglik"] = coefficients, ses, toFloat(values[4])
	base["certificate"], base["whole_fit_certificate"] = cert, true
	base["n"] = counts[3].Int64()
	base["chain"] = chain.Measurement()
	base["engine_peer_bytes"], base["engine_rounds"] = r.count.Bytes, r.count.Rounds
	base["wall_seconds"] = time.Since(start).Seconds()
	base["scope"] = "intercept-only three-class fit on private eligibility intersection; protected admission/start/final guard; arbitrary-covariate private multinomial guard remains pending"
	return base
}

func TestPrivateMultinomialFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_PRIVATE_MULTI_INPUT")
	if path == "" {
		t.Skip("explicit private multinomial fixture")
	}
	data, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var d privateMultiData
	if e = decodeDesignFixture(data, &d); e != nil {
		t.Fatal(e)
	}
	result := runPrivateMultinomial(t, d)
	encoded, e := json.Marshal(result)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(os.Getenv("DSVERT_P5_PRIVATE_MULTI_OUTPUT"), encoded, 0600); e != nil {
		t.Fatal(e)
	}
}
