//go:build dsvert_p5_test

package mpc

// G1-G6/G8: owner-local whitening, protected C, E^2, E^4, trace(E^8),
// and the single checked decision. Products/comparisons use the existing
// authenticated engine (MPC spec steps 5, 7, 9-10), not a new protocol.
import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
)

const mGuardFraction uint = 40 // exact products of the G8 20-bit columns

type mGuardRequest struct {
	Name, Rho, FinalRho string
	Owners, K           int
	Q                   [][]int64 // frozen locally whitened columns, rounded to 20 bits
	ColumnOwners        []int
	Eligible            [][]bool
	A                   []string // owner-local upward-rounded top-(k-1), at 40 bits
	LocalPass           []bool
	Revisions           []string
}

// G8 rounding: ||delta column|| <= sqrt(n)*2^-21. The floating QR columns
// have norm <=2 (checked by the R producer). Thus each C entry changes by
// at most 4*ceil(sqrt(n))*2^-21+n*2^-42 and its spectral norm by at most p
// times that in Frobenius norm (and hence Schatten 8 norm). The Schatten norm
// triangle inequality bounds trace(E^8)^(1/8) by the rounded value's norm plus
// this allowance. Reserve it in 1-s, avoiding a protected root calculation.
// All subsequent polynomials are exact integers: MPC step 10 explicitly
// leaves integer products untruncated. There is no stochastic rounding gap.
func mGuardMargin(n, p int) *big.Int {
	nn := big.NewInt(int64(n))
	r := new(big.Int).Sqrt(nn)
	if new(big.Int).Mul(r, r).Cmp(nn) < 0 {
		r.Add(r, big.NewInt(1))
	}
	// ceil(2^40*p*(4*r/2^21+n/2^42)) = ceil(p*(2^21*r+n/4)).
	v := new(big.Int).Add(new(big.Int).Lsh(r, 23), nn)
	v.Mul(v, big.NewInt(int64(p))).Add(v, big.NewInt(3))
	return v.Quo(v, big.NewInt(4))
}

func mGuardPlan(t *testing.T, d mGuardRequest) (Plan, *big.Rat, uint) {
	t.Helper()
	n, p := len(d.Q), len(d.ColumnOwners)
	rho, ok := new(big.Rat).SetString(d.Rho)
	final, ok2 := new(big.Rat).SetString(d.FinalRho)
	if !ok || !ok2 || rho.Cmp(big.NewRat(1, 1)) < 0 || final.Cmp(big.NewRat(1, 1)) < 0 ||
		d.Owners < 2 || d.Owners > 3 || d.K < 2 || n < d.K || p == 0 || len(d.Eligible) != d.Owners ||
		len(d.A) != d.Owners || len(d.LocalPass) != d.Owners || len(d.Revisions) != d.Owners {
		t.Fatal("invalid joint guard fixture")
	}
	for j, o := range d.ColumnOwners {
		if o < 0 || o >= d.Owners || j >= p {
			t.Fatal("guard column ownership")
		}
	}
	for _, row := range d.Q {
		if len(row) != p {
			t.Fatal("guard row shape")
		}
		for _, v := range row {
			if v < -(1<<20) || v > 1<<20 {
				t.Fatal("guard local basis bound")
			}
		}
	}
	for o, eligible := range d.Eligible {
		if len(eligible) != n || d.Revisions[o] == "" {
			t.Fatal("guard eligibility or revision")
		}
	}
	plan := testPlan(d.Owners)
	plan.Family, plan.Job = "joint-whitened-guard", d.Name
	settings, _ := json.Marshal([]any{d.Rho, d.K, "9/10", n, d.ColumnOwners})
	plan.Cohort = string(settings)
	plan.MemoryBytes = 256 << 20
	plan.Wires, plan.Releases, plan.Exits = nil, []string{"fit-total"}, []string{"pass"}
	for o := range plan.Sources {
		plan.Sources[o].Revision = d.Revisions[o]
		plan.Wires = append(plan.Wires, Wire{Name: fmt.Sprintf("a/%d", o), Op: "input", Owner: plan.Owners[o],
			Bound: new(big.Int).Mul(big.NewInt(int64(d.K)), pow2(mGuardFraction)).String(), Minimum: "0", Fraction: mGuardFraction})
	}
	bound := new(big.Int).Mul(big.NewInt(int64(n+1)), pow2(mGuardFraction))
	for i := 0; i < p*(p+1)/2; i++ {
		plan.Wires = append(plan.Wires, Wire{Name: fmt.Sprintf("C/%d", i), Op: "input", Owner: plan.Owners[0], Bound: bound.String(), Fraction: mGuardFraction})
	}
	// Covers every degree-eight integer, including both comparison operands.
	base := new(big.Int).Mul(big.NewInt(int64((n+1)*(p+1)*(d.K+1)*(d.Owners+1))),
		new(big.Int).Add(rho.Num(), new(big.Int).Mul(big.NewInt(9), rho.Denom())))
	width := 8*(mGuardFraction+uint(base.BitLen())) + 8
	plan.Wires = append(plan.Wires, Wire{Name: "pass", Op: "input", Owner: plan.Owners[0], Bound: "1"},
		Wire{Name: "fit-total", Op: "input", Owner: plan.Owners[0], Bound: bound.String(), Fraction: mGuardFraction},
		Wire{Name: "internal-bound", Op: "input", Owner: plan.Owners[0], Bound: pow2(width).String()})
	var err error
	plan, err = plan.WithSizedField()
	if err != nil {
		t.Fatal(err)
	}
	return plan, rho, width
}

func mSquare(s *Session, label string, a []value, p int) ([]value, error) {
	// One row of the triangular result at a time bounds scratch at O(p^2),
	// while independent Beaver products within the row share one exchange.
	out := make([]value, p*p)
	for i := 0; i < p; i++ {
		left, right := []value{}, []value{}
		for j := i; j < p; j++ {
			for k := 0; k < p; k++ {
				left, right = append(left, a[i*p+k]), append(right, a[k*p+j])
			}
		}
		v, err := s.products(fmt.Sprintf("%s/row%d", label, i), left, right)
		if err != nil {
			return nil, err
		}
		for j := i; j < p; j++ {
			x := s.public(new(big.Int))
			for k := 0; k < p; k++ {
				x = s.plus(x, v[(j-i)*p+k])
			}
			out[i*p+j], out[j*p+i] = x, x
		}
	}
	return out, nil
}

func mGuardPolynomial(s *Session, rho *big.Rat, n, p int, width uint) (value, error) {
	E := make([]value, p*p)
	for i, h := 0, 0; i < p; i++ {
		for j := i; j < p; j++ {
			x := s.times(s.values[fmt.Sprintf("C/%d", h)], big.NewInt(-1))
			if i == j {
				x = s.plus(x, s.public(pow2(mGuardFraction)))
			}
			E[i*p+j], E[j*p+i] = x, x
			h++
		}
	}
	E2, err := mSquare(s, "E2", E, p)
	if err != nil {
		return value{}, err
	}
	E4, err := mSquare(s, "E4", E2, p)
	if err != nil {
		return value{}, err
	}
	squares, err := s.products("trace8", E4, E4)
	if err != nil {
		return value{}, err
	}
	trace := s.public(new(big.Int))
	for _, v := range squares {
		trace = s.plus(trace, v)
	}
	den := new(big.Int).Mul(big.NewInt(9), rho.Denom())
	sumA := s.public(new(big.Int))
	for o := range s.plan.Owners {
		sumA = s.plus(sumA, s.values[fmt.Sprintf("a/%d", o)])
	}
	gap := s.minus(s.public(new(big.Int).Mul(den, new(big.Int).Sub(pow2(mGuardFraction), mGuardMargin(n, p)))),
		s.times(sumA, new(big.Int).Mul(big.NewInt(10), rho.Num())))
	positive, err := s.ltzValue("s-below-one", s.times(gap, big.NewInt(-1)), width)
	if err != nil {
		return value{}, err
	}
	power := gap
	for i := 0; i < 3; i++ {
		v, e := s.products(fmt.Sprintf("gap-power/%d", i), []value{power}, []value{power})
		if e != nil {
			return value{}, e
		}
		power = v[0]
	}
	difference := s.minus(s.times(trace, new(big.Int).Exp(den, big.NewInt(8), nil)), power)
	coupled, err := s.ltzValue("coupling", difference, width)
	if err != nil {
		return value{}, err
	}
	return mAnd(s, "guard-and", []value{positive, coupled})
}

func runJointGuard(t *testing.T, d mGuardRequest) map[string]any {
	t.Helper()
	start := time.Now()
	plan, rho, width := mGuardPlan(t, d)
	for _, pass := range d.LocalPass {
		if !pass {
			return map[string]any{"name": d.Name, "owners": d.Owners, "pass": false, "layer_one": false,
				"released_bits": 0, "client_totals": nil, "production_release": false}
		}
	}
	n, p := len(d.Q), len(d.ColumnOwners)
	bound := new(big.Int).Mul(big.NewInt(int64(n+1)), pow2(mGuardFraction))
	chain := cross.NewSyntheticShares(t, d.Owners, 1, bound)
	count := p * (p + 1) / 2
	C := make([]*big.Int, count)
	for i := range C {
		C[i] = new(big.Int)
	}
	// Stream tiles to the existing chain fixture. Only the test dealer adds
	// the condensed tile totals; no owner or client reconstructs a C entry.
	tile := max(1, 32768/count)
	for first := 0; first < n; first += tile {
		terms := make([][][]*big.Int, min(tile, n-first))
		for row := range terms {
			i := first + row
			terms[row] = make([][]*big.Int, d.Owners)
			for o := range terms[row] {
				terms[row][o] = make([]*big.Int, count)
				for j, h := 0, 0; j < p; j++ {
					for k := j; k < p; k++ {
						v := big.NewInt(1)
						if !d.Eligible[o][i] {
							v.SetInt64(0)
						}
						if d.ColumnOwners[j] == o {
							v.Mul(v, big.NewInt(d.Q[i][j]))
						}
						if d.ColumnOwners[k] == o {
							v.Mul(v, big.NewInt(d.Q[i][k]))
						}
						terms[row][o][h] = v
						h++
					}
				}
			}
		}
		shares, alpha := chain.Convert(t, terms)
		values := chain.DealerTotalsForTest(t, shares, alpha, bound)
		for j, v := range values {
			C[j].Add(C[j], v)
		}
		for _, share := range shares {
			share.Close()
		}
	}
	r := newCoxRunner(t, plan, "dealer", "")
	defer r.Close()
	for h, c := range C {
		r.entry(t, fmt.Sprintf("C/%d", h), c)
	}
	// A representative model total comes from the same frozen design and
	// cohort. It cannot leave until both layers and the final band check pass.
	r.entry(t, "fit-total", C[0])
	digest, _ := plan.Digest()
	bits, finalOK := make([]bool, d.Owners), make([]bool, d.Owners)
	replies := make([][][]byte, d.Owners)
	r.run(t, func(o int, s *Session) error {
		if v, e := (mPermit{}).release(s, digest, plan.Releases); v != nil || e == nil {
			return errors.New("model total released before the guard")
		}
		if err := s.Begin("joint-guard"); err != nil {
			return err
		}
		for j, owner := range plan.Owners {
			var clear []*big.Int
			if j == o {
				a, ok := new(big.Int).SetString(d.A[j], 10)
				if !ok {
					return errors.New("invalid local leverage upper bound")
				}
				clear = []*big.Int{a}
			}
			if _, err := s.Input(owner, fmt.Sprintf("a/%d", j), clear); err != nil {
				return err
			}
		}
		pass, err := mGuardPolynomial(s, rho, n, p, width)
		if err != nil {
			return err
		}
		g, err := mOwnerBit(s, "joint-guard", pass)
		if err != nil {
			return err
		}
		bits[o] = g.pass
		wrong := digest
		wrong[0] ^= 1
		if v, e := g.release(s, wrong, plan.Releases); v != nil || e == nil {
			return errors.New("guard accepted a different frame or plan")
		}
		final, _ := new(big.Rat).SetString(d.FinalRho)
		// G6: a larger final band needs a new guard run before any release.
		if final.Cmp(rho) > 0 {
			g.pass = false
		}
		finalOK[o] = g.pass
		if !g.pass {
			if v, e := g.release(s, digest, plan.Releases); v != nil || e == nil {
				return errors.New("model total released after refusal or band change")
			}
			return nil
		}
		replies[o], err = g.release(s, digest, plan.Releases)
		return err
	})
	for o := range bits {
		if bits[o] != bits[0] || finalOK[o] != finalOK[0] {
			t.Fatal("guard agreement")
		}
	}
	return map[string]any{"name": d.Name, "owners": d.Owners, "n": n, "p": p, "tau": "9/10", "rho": d.Rho,
		"layer_one": true, "pass": bits[0], "final_pass": finalOK[0], "owner_bits": bits, "released_bits": 1,
		"client_totals": mClientTotals(t, r, replies), "owner_moment_releases": 0, "entry": "test dealer", "preprocessing": "dealer",
		"chain": chain.Measurement(), "engine_peer_bytes": r.count.Bytes, "engine_rounds": r.count.Rounds,
		"fraction": mGuardFraction, "column_fraction": 20, "field_bits": r.sessions[0].field.prime.BitLen(),
		"rounding_spectral_allowance": new(big.Rat).SetFrac(mGuardMargin(n, p), pow2(mGuardFraction)).RatString(),
		"exact_integer_polynomial":    true, "wall_seconds": time.Since(start).Seconds(), "production_release": false,
		"plan_digest": fmt.Sprintf("%x", digest)}
}

func TestJointGuardFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_JOINT_GUARD_INPUT")
	if path == "" {
		t.Skip("explicit synthetic joint guard fixtures")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var requests []mGuardRequest
	if err = json.Unmarshal(data, &requests); err != nil || len(requests) == 0 {
		t.Fatal("invalid joint guard fixtures", err)
	}
	results := []map[string]any{}
	for _, d := range requests {
		t.Run(d.Name, func(t *testing.T) { results = append(results, runJointGuard(t, d)) })
	}
	data, err = json.Marshal(results)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(os.Getenv("DSVERT_P5_JOINT_GUARD_OUTPUT"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestJointGuardStrictBoundaries(t *testing.T) {
	for _, owners := range []int{2, 3} {
		for _, axis := range []string{"coupling", "s"} {
			for _, side := range []int64{-1, 0, 1} {
				t.Run(fmt.Sprintf("%d/%s/%d", owners, axis, side), func(t *testing.T) {
					const n = 16
					S, margin := pow2(mGuardFraction), mGuardMargin(n, 1)
					d := mGuardRequest{Name: t.Name(), Owners: owners, K: 3, Rho: "1", FinalRho: "1", ColumnOwners: []int{0}, Q: make([][]int64, n)}
					for i := range d.Q {
						d.Q[i] = []int64{0}
					}
					for o := 0; o < owners; o++ {
						d.Eligible = append(d.Eligible, make([]bool, n))
						d.A, d.LocalPass, d.Revisions = append(d.A, "0"), append(d.LocalPass, true), append(d.Revisions, "boundary")
					}
					C, a := new(big.Int).Sub(margin, big.NewInt(side)), new(big.Int)
					if axis == "s" {
						// With C=I, set gap exactly to zero, then move one input
						// ULP either side. A negative gap must not pass its eighth power.
						C.Set(S)
						a.Quo(S, big.NewInt(2))
						d.Rho = new(big.Rat).SetFrac(new(big.Int).Mul(big.NewInt(9), new(big.Int).Sub(S, margin)), new(big.Int).Mul(big.NewInt(10), a)).RatString()
						a.Add(a, big.NewInt(side))
					}
					p, rho, width := mGuardPlan(t, d)
					r := newCoxRunner(t, p, "dealer", "")
					defer r.Close()
					r.entry(t, "C/0", C)
					for o := 0; o < owners; o++ {
						v := new(big.Int)
						if o == 0 {
							v.Set(a)
						}
						r.entry(t, fmt.Sprintf("a/%d", o), v)
					}
					r.run(t, func(_ int, s *Session) error {
						if err := s.Begin("boundary"); err != nil {
							return err
						}
						bit, err := mGuardPolynomial(s, rho, n, 1, width)
						if err != nil {
							return err
						}
						g, err := mOwnerBit(s, "boundary", bit)
						if err == nil && g.pass != (side < 0) {
							return errors.New("strict guard boundary changed")
						}
						return err
					})
				})
			}
		}
	}
}
