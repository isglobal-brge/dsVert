//go:build dsvert_p5_test

package mpc

// Gail-Lubin-Rubinstein elementary-symmetric and derivative recurrence, spec
// steps 18 and 30. Each owner shifts its covariate by one for the recurrence;
// the final linear identities undo that shift inside the engine.
import (
	"fmt"
	"math"
	"math/big"
	"testing"
	"time"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

const exactFraction uint = 72

// For d<=2, subset weights are at most 2^(2*owners); shifted second
// derivatives add at most (2*d)^2. The remaining factor covers lower
// orders and the temporary sums in the derivative recurrence.
func exactRangeBits(n, owners int) uint {
	return uint(new(big.Int).Binomial(int64(n), 2).BitLen() + 2*owners + 6)
}

type exactFrame struct {
	e    [][]value
	d1   [][2][]value
	v    []value
	vx   [][2]value
	x    [][2]value
	endE value
	endD [2]value
}

func exactFactor(pass, event, row, owner int) string {
	return fmt.Sprintf("exact/p%d/e%d/r%d/o%d", pass, event, row, owner)
}
func exactX(row, j int) string            { return fmt.Sprintf("exact/x%d/%d", row, j) }
func exactH(pass, event, j, k int) string { return coxName(pass, event, fmt.Sprintf("H%d%d", j, k)) }

func exactFirst(s *Session, pass, event, n, d int) (*exactFrame, error) {
	label := fmt.Sprintf("exact/p%d/e%d", pass, event)
	frame := &exactFrame{e: make([][]value, n+1), d1: make([][2][]value, n+1), v: make([]value, n), vx: make([][2]value, n), x: make([][2]value, n)}
	left, right := make([]value, n), make([]value, n)
	for i := 0; i < n; i++ {
		frame.v[i] = s.values[exactFactor(pass, event, i, 0)]
		for j := 0; j < 2; j++ {
			frame.x[i][j] = s.values[exactX(i, j)]
		}
	}
	for owner := 1; owner < len(s.plan.Owners); owner++ {
		for i := 0; i < n; i++ {
			left[i] = frame.v[i]
			right[i] = s.values[exactFactor(pass, event, i, owner)]
		}
		v, err := s.products(fmt.Sprintf("%s/owners%d", label, owner), left, right)
		if err != nil {
			return nil, err
		}
		copy(frame.v, v)
	}
	for j := 0; j < 2; j++ {
		for i := 0; i < n; i++ {
			left[i] = frame.v[i]
			right[i] = frame.x[i][j]
		}
		v, err := s.products(fmt.Sprintf("%s/vx%d", label, j), left, right)
		if err != nil {
			return nil, err
		}
		for i := range v {
			frame.vx[i][j] = v[i]
		}
	}
	frame.e[0] = make([]value, d+1)
	for j := 0; j < 2; j++ {
		frame.d1[0][j] = make([]value, d+1)
	}
	for k := 0; k <= d; k++ {
		frame.e[0][k] = s.public(new(big.Int))
		for j := 0; j < 2; j++ {
			frame.d1[0][j][k] = s.public(new(big.Int))
		}
	}
	// Order k has fraction k*owners*f. Products and additions are exact;
	// only the completed moments are rescaled for the reciprocal/exit graph.
	frame.e[0][0] = s.public(big.NewInt(1))
	for i := 0; i < n; i++ {
		frame.e[i+1] = append([]value{}, frame.e[i]...)
		for j := 0; j < 2; j++ {
			frame.d1[i+1][j] = append([]value{}, frame.d1[i][j]...)
		}
		for k := 1; k <= d; k++ {
			if k > i+1 {
				continue
			}
			if k == 1 {
				// Degree zero is the public constant one, with zero
				// derivatives. This recurrence level is entirely linear.
				frame.e[i+1][k] = s.plus(frame.e[i][k], frame.v[i])
				for j := 0; j < 2; j++ {
					frame.d1[i+1][j][k] = s.plus(frame.d1[i][j][k], frame.vx[i][j])
				}
				continue
			}
			id := fmt.Sprintf("%s/r%d/k%d", label, i, k)
			a := []value{frame.v[i], frame.v[i], frame.vx[i][0], frame.v[i], frame.vx[i][1]}
			b := []value{frame.e[i][k-1], frame.d1[i][0][k-1], frame.e[i][k-1], frame.d1[i][1][k-1], frame.e[i][k-1]}
			v, err := s.products(id, a, b)
			if err != nil {
				return nil, err
			}
			frame.e[i+1][k] = s.plus(frame.e[i][k], v[0])
			for j := 0; j < 2; j++ {
				frame.d1[i+1][j][k] = s.plus(frame.d1[i][j][k], s.plus(v[1+2*j], v[2+2*j]))
			}
		}
	}
	rawFraction := uint(d*len(s.plan.Owners)) * exactFraction
	integerBits := rawFraction + exactRangeBits(n, len(s.plan.Owners))
	var err error
	frame.endE, err = s.cut(label+"/end-e", frame.e[n][d], integerBits, rawFraction-exactFraction)
	if err != nil {
		return nil, err
	}
	s.store(coxName(pass, event, "R"), frame.endE)
	for j := 0; j < 2; j++ {
		frame.endD[j], err = s.cut(fmt.Sprintf("%s/end-d%d", label, j), frame.d1[n][j][d], integerBits, rawFraction-exactFraction)
		if err != nil {
			return nil, err
		}
		s.store(coxName(pass, event, fmt.Sprint("G", j)), s.minus(frame.endD[j], s.times(frame.endE, big.NewInt(int64(d)))))
	}
	return frame, nil
}
func exactSecond(s *Session, pass, event, d int, frame *exactFrame) error {
	n := len(frame.v)
	rawFraction := uint(d*len(s.plan.Owners)) * exactFraction
	integerBits := rawFraction + exactRangeBits(n, len(s.plan.Owners))
	for j := 0; j < 2; j++ {
		for k := j; k < 2; k++ {
			label := fmt.Sprintf("exact/final/e%d/H%d%d", event, j, k)
			a, b := make([]value, n), make([]value, n)
			for i := 0; i < n; i++ {
				a[i] = frame.vx[i][j]
				b[i] = frame.x[i][k]
			}
			vxx, err := s.products(label+"/vxx", a, b)
			if err != nil {
				return err
			}
			q := make([]value, d+1)
			for h := range q {
				q[h] = s.public(new(big.Int))
			}
			for i := 0; i < n; i++ {
				for h := d; h >= 1; h-- {
					if h > i+1 {
						continue
					}
					if h == 1 {
						q[h] = s.plus(q[h], vxx[i])
						continue
					}
					id := fmt.Sprintf("%s/r%d/k%d", label, i, h)
					v, err := s.products(id, []value{frame.v[i], frame.vx[i][j], frame.vx[i][k], vxx[i]}, []value{q[h-1], frame.d1[i][k][h-1], frame.d1[i][j][h-1], frame.e[i][h-1]})
					if err != nil {
						return err
					}
					sum := s.plus(s.plus(v[0], v[1]), s.plus(v[2], v[3]))
					q[h] = s.plus(q[h], sum)
				}
			}
			z, err := s.cut(label+"/end", q[d], integerBits, rawFraction-exactFraction)
			if err != nil {
				return err
			}
			corrected := s.plus(s.minus(z, s.times(s.plus(frame.endD[j], frame.endD[k]), big.NewInt(int64(d)))), s.times(frame.endE, big.NewInt(int64(d*d))))
			s.store(exactH(pass, event, j, k), corrected)
		}
	}
	return nil
}

// The same nonnegative recurrence propagates exact rational interval errors.
// This includes local exponentials, each owner product and each actual cut.
func exactMomentError(t *testing.T, n, d, owners int) *big.Rat {
	t.Helper()
	f := exactFraction
	add := func(a, b fixed.Bound) fixed.Bound {
		v, e := fixed.Add(a, b)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	cut := func(a fixed.Bound) fixed.Bound {
		v, e := fixed.Rescale(a, f)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	local, _ := fixed.New(new(big.Rat), big.NewRat(2, 1), fixed.ULP(f), f)
	v := fixed.Multiply(local, local)
	if owners == 3 {
		v = fixed.Multiply(v, exactBound(new(big.Rat), big.NewRat(1, 1), f))
	}
	// The public joint predictor band is 1/2, hence exp(eta)<2 even though
	// the independent local boxes are wider. Retain their full error bound.
	v, _ = fixed.New(new(big.Rat), big.NewRat(2, 1), v.Error(), uint(owners)*f)
	x := exactBound(new(big.Rat), big.NewRat(2, 1), 0)
	vx := fixed.Multiply(v, x)
	vxx := fixed.Multiply(vx, x)
	e, a, b := make([]fixed.Bound, d+1), make([]fixed.Bound, d+1), make([]fixed.Bound, d+1)
	for k := range e {
		zero := exactBound(new(big.Rat), new(big.Rat), uint(k*owners)*f)
		e[k], a[k], b[k] = zero, zero, zero
	}
	e[0] = exactBound(big.NewRat(1, 1), big.NewRat(1, 1), 0)
	for i := 0; i < n; i++ {
		for k := d; k >= 1; k-- {
			nextB := add(b[k], add(add(fixed.Multiply(v, b[k-1]), fixed.Multiply(vx, a[k-1])), add(fixed.Multiply(vx, a[k-1]), fixed.Multiply(vxx, e[k-1]))))
			nextA := add(a[k], add(fixed.Multiply(v, a[k-1]), fixed.Multiply(vx, e[k-1])))
			nextE := add(e[k], fixed.Multiply(v, e[k-1]))
			e[k], a[k], b[k] = nextE, nextA, nextB
		}
	}
	e[d], a[d], b[d] = cut(e[d]), cut(a[d]), cut(b[d])
	out := e[d].Error()
	ge := new(big.Rat).Add(a[d].Error(), new(big.Rat).Mul(big.NewRat(int64(d), 1), e[d].Error()))
	he := new(big.Rat).Add(b[d].Error(), new(big.Rat).Add(new(big.Rat).Mul(big.NewRat(int64(2*d), 1), a[d].Error()), new(big.Rat).Mul(big.NewRat(int64(d*d), 1), e[d].Error())))
	for _, r := range []*big.Rat{ge, he} {
		if r.Cmp(out) > 0 {
			out.Set(r)
		}
	}
	return out
}

func runExactCox(t *testing.T, D coxData) map[string]any {
	t.Helper()
	start := time.Now()
	n, owners := len(D.X), D.Owners
	if owners == 0 {
		owners = 2
		D.Owners = 2
	}
	if owners < 2 || owners > 3 || n < 2 || len(D.Time) != n || len(D.Status) != n || len(D.Strata) != n || len(D.Start) != 0 {
		t.Fatal("exact synthetic fixture shape")
	}
	events := []coxEvent{}
	seen := map[[2]int64]bool{}
	for i, x := range D.X {
		if len(x) != 2 || x[0] < -1 || x[0] > 1 || x[1] < -1 || x[1] > 1 || D.Status[i] < 0 || D.Status[i] > 1 {
			t.Fatal("exact synthetic fixture domain")
		}
		key := [2]int64{D.Strata[i], D.Time[i]}
		if D.Status[i] == 1 && !seen[key] {
			events = append(events, coxEvent{time: D.Time[i], stratum: D.Strata[i]})
			seen[key] = true
		}
	}
	for e := range events {
		events[e].risk = make([]bool, n)
		for i := range D.X {
			events[e].risk[i] = D.Strata[i] == events[e].stratum && D.Time[i] >= events[e].time
			if D.Strata[i] == events[e].stratum && D.Time[i] == events[e].time {
				events[e].deaths += D.Status[i]
			}
		}
		if events[e].deaths < 1 || events[e].deaths > 2 {
			t.Fatal("exact fixture numerical profile covers tie groups of one or two")
		}
	}
	E := len(events)
	if E == 0 {
		t.Fatal("no exact events")
	}
	momentRows := int(new(big.Int).Binomial(int64(n), 2).Int64())
	p := coxPlan(t, momentRows, E, owners, exactFraction)
	p.Family = "synthetic-exact-C-B"
	// Charge the largest shifted moment at its exact uncut scale plus the
	// unchanged mask margin. The bound grows with the public row count.
	rawFraction := uint(2*owners) * exactFraction
	p.Wires = append(p.Wires, Wire{Name: "exact/internal-bound", Op: "input", Owner: p.Owners[owners-1], Fraction: rawFraction, Bound: pow2(rawFraction + exactRangeBits(n, owners)).String()})
	var err error
	p, err = p.WithSizedField()
	if err != nil {
		t.Fatal(err)
	}
	for i := range D.X {
		for j := 0; j < 2; j++ {
			p.Wires = append(p.Wires, Wire{Name: exactX(i, j), Op: "input", Owner: p.Owners[j], Bound: "2"})
		}
	}
	for pass := 0; pass < coxPasses; pass++ {
		for e := range events {
			for i := range D.X {
				for o := 0; o < owners; o++ {
					p.Wires = append(p.Wires, Wire{Name: exactFactor(pass, e, i, o), Op: "input", Owner: p.Owners[o], Fraction: exactFraction, Bound: new(big.Int).Mul(big.NewInt(2), pow2(exactFraction)).String()})
				}
			}
			for j := 0; j < 2; j++ {
				p.Exits = append(p.Exits, coxName(pass, e, fmt.Sprint("G", j)))
				for k := j; k < 2; k++ {
					name := exactH(pass, e, j, k)
					p.Wires = append(p.Wires, Wire{Name: name, Op: "input", Owner: p.Owners[owners-1], Fraction: exactFraction, Bound: new(big.Int).Mul(big.NewInt(int64(36*momentRows)), pow2(exactFraction)).String()})
					p.Exits = append(p.Exits, name)
				}
			}
		}
	}
	runner := newCoxRunner(t, p, D.Backend, D.BitBackend)
	for i, x := range D.X {
		for j := 0; j < 2; j++ {
			runner.entry(t, exactX(i, j), big.NewInt(x[j]+1))
		}
	}
	bound := pow2(100 + uint(owners)*exactFraction)
	chain := cross.NewSyntheticShares(t, owners, n, bound)
	ones := func(size int) []*big.Int {
		v := make([]*big.Int, size)
		for i := range v {
			v[i] = big.NewInt(1)
		}
		return v
	}
	publicOne := func(size int) []cross.LaneShare {
		local := make([][]*big.Int, owners)
		for o := range local {
			local[o] = make([]*big.Int, size)
			for i := range local[o] {
				local[o][i] = new(big.Int)
				if o == owners-1 {
					local[o][i].SetInt64(1)
				}
			}
		}
		return chain.IntegerFactors(local)
	}
	convertInts := func(local [][]*big.Int) ([]cross.LaneShare, []uint64) {
		terms := make([][][]*big.Int, owners)
		for source := range terms {
			terms[source] = make([][]*big.Int, owners)
			for o := range terms[source] {
				terms[source][o] = ones(len(local[source]))
			}
			terms[source][source] = local[source]
		}
		return chain.Convert(t, terms)
	}
	extract := func(local [][]*big.Int, width, col int) [][]*big.Int {
		out := make([][]*big.Int, owners)
		for o := range out {
			for e := 0; e < E; e++ {
				out[o] = append(out[o], local[o][width*e+col])
			}
		}
		return out
	}
	exit := func(names []string) [][]*big.Int {
		local := make([][]*big.Int, owners)
		runner.run(t, func(o int, s *Session) error {
			h, err := s.ExitIntegers(names)
			if err != nil {
				return err
			}
			for _, v := range h {
				x, err := v.Factor()
				if err != nil {
					return err
				}
				local[o] = append(local[o], x)
			}
			return nil
		})
		return local
	}
	eventTotals := make([]*big.Int, 2)
	for j := 0; j < 2; j++ {
		terms := make([][][]*big.Int, n)
		for i, x := range D.X {
			terms[i] = make([][]*big.Int, owners)
			for o := range terms[i] {
				terms[i][o] = ones(1)
			}
			terms[i][j][0].SetInt64(x[j])
			terms[i][owners-1][0].Mul(terms[i][owners-1][0], big.NewInt(D.Status[i]))
		}
		v, a := chain.Convert(t, terms)
		eventTotals[j] = chain.Product(t, v, publicOne(1), a, bound, fmt.Sprint("exact/event", j), fmt.Sprint("exact/event", j))
	}
	beta := []float64{0, 0}
	// Each compiled tie group contributes at most two deaths. Scale the
	// initial score metric by that public schedule, then let BFGS update it.
	B := [2][2]float64{{1 / float64(2*E), 0}, {0, 1 / float64(2*E)}}
	frames := make([][]*exactFrame, owners)
	for i := range frames {
		frames[i] = make([]*exactFrame, E)
	}
	var inverseFactors []cross.LaneShare
	var scoreRat []*big.Rat
	var inverseError *big.Rat
	momentError := exactMomentError(t, n, 2, owners)
	previousBeta := []float64{0, 0}
	newtonSchedule := []uint{}
	pass := func(iter int) []float64 {
		if math.Abs(beta[0])+math.Abs(beta[1]) > .5 {
			t.Fatal("exact Cox public predictor band exceeded")
		}
		steps := uint(0)
		if iter > 0 {
			steps = coxNewtonChoiceAt(t, previousBeta, beta, 2, momentError, exactFraction)
		}
		newtonSchedule = append(newtonSchedule, steps)
		copy(previousBeta, beta)
		chain.ForgetUploads()
		runner.run(t, func(_ int, s *Session) error { return s.Begin(fmt.Sprint("exact/pass", iter)) })
		for e, event := range events {
			for i, x := range D.X {
				for o := 0; o < owners; o++ {
					eta := new(big.Rat)
					if o < 2 {
						eta.Mul(new(big.Rat).SetFloat64(beta[o]), big.NewRat(x[o], 1))
					}
					v := coxExp(t, eta, exactFraction)
					if o == owners-1 && !event.risk[i] {
						v.SetInt64(0)
					}
					runner.entry(t, exactFactor(iter, e, i, o), v)
				}
			}
		}
		runner.run(t, func(o int, s *Session) error {
			for e, event := range events {
				var err error
				frames[o][e], err = exactFirst(s, iter, e, n, int(event.deaths))
				if err != nil {
					return err
				}
				name := coxName(iter, e, "A")
				if iter == 0 {
					count := int64(0)
					for _, yes := range event.risk {
						if yes {
							count++
						}
					}
					count = new(big.Int).Binomial(count, event.deaths).Int64()
					var input []*big.Int
					if o == owners-1 {
						input = []*big.Int{roundRat(big.NewRat(1, count), exactFraction)}
					}
					if _, err = s.Input(p.Owners[owners-1], name, input); err != nil {
						return err
					}
					if s.numeric == nil {
						s.numeric = map[string]numericRange{}
					}
					s.numeric[name] = numericRange{new(big.Rat).Sub(big.NewRat(1, int64(momentRows)), fixed.ULP(exactFraction)), new(big.Rat).Add(big.NewRat(1, 1), fixed.ULP(exactFraction)), fixed.ULP(exactFraction), coxName(iter, e, "R")}
				} else {
					chosen := coxNewtonName(iter, e, steps)
					if _, err = s.Newton(chosen, Share{s, coxName(iter, e, "R")}, Share{s, coxName(iter-1, e, "A")}); err != nil {
						return err
					}
					s.store(name, s.values[chosen])
					s.numeric[name] = s.numeric[chosen]
				}
			}
			return nil
		})
		names := []string{}
		inverseError = new(big.Rat)
		for e := range events {
			names = append(names, coxName(iter, e, "A"), coxName(iter, e, "G0"), coxName(iter, e, "G1"))
			er := runner.sessions[0].numeric[coxName(iter, e, "A")].error
			if er.Cmp(inverseError) > 0 {
				inverseError.Set(er)
			}
		}
		local := exit(names)
		inverseFactors = chain.IntegerFactors(extract(local, 3, 0))
		scoreRat = make([]*big.Rat, 2)
		score := make([]float64, 2)
		for j := 0; j < 2; j++ {
			v, a := convertInts(extract(local, 3, 1+j))
			label := fmt.Sprintf("exact/pass%d/score%d", iter, j)
			total := chain.Product(t, v, inverseFactors, a, bound, label, label)
			scoreRat[j] = new(big.Rat).Sub(new(big.Rat).SetInt(eventTotals[j]), new(big.Rat).SetFrac(total, pow2(2*exactFraction)))
			score[j] = toFloat(scoreRat[j])
		}
		t.Logf("Exact Cox pass %d complete: score %.3g", iter, maxAbs(score))
		return score
	}
	current := pass(0)
	iteration := 0
	for maxAbs(current) > 1e-13 && iteration+1 < coxPasses {
		step := []float64{B[0][0]*current[0] + B[0][1]*current[1], B[1][0]*current[0] + B[1][1]*current[1]}
		damp := math.Max(1, 8*(math.Abs(step[0])+math.Abs(step[1])))
		for j := range step {
			step[j] /= damp
			beta[j] += step[j]
		}
		iteration++
		next := pass(iteration)
		y := []float64{current[0] - next[0], current[1] - next[1]}
		sy := step[0]*y[0] + step[1]*y[1]
		if sy > 0 {
			V := [2][2]float64{{1 - step[0]*y[0]/sy, -step[0] * y[1] / sy}, {-step[1] * y[0] / sy, 1 - step[1]*y[1]/sy}}
			var updated [2][2]float64
			for i := 0; i < 2; i++ {
				for j := 0; j < 2; j++ {
					updated[i][j] = step[i] * step[j] / sy
					for k := 0; k < 2; k++ {
						for l := 0; l < 2; l++ {
							updated[i][j] += V[i][k] * B[k][l] * V[j][l]
						}
					}
				}
			}
			B = updated
		}
		current = next
	}
	if maxAbs(current) > 1e-13 {
		t.Fatal("exact Cox did not converge")
	}
	runner.run(t, func(o int, s *Session) error {
		if err := s.Begin("exact/final"); err != nil {
			return err
		}
		for e, event := range events {
			if err := exactSecond(s, iteration, e, int(event.deaths), frames[o][e]); err != nil {
				return err
			}
			for j := 0; j < 2; j++ {
				v, err := s.Mul(coxName(iteration, e, fmt.Sprint("GA", j)), Share{s, coxName(iteration, e, fmt.Sprint("G", j))}, Share{s, coxName(iteration, e, "A")})
				if err != nil {
					return err
				}
				if _, err = s.TruncPr(coxName(iteration, e, fmt.Sprint("M", j)), v); err != nil {
					return err
				}
			}
			if _, err := s.Transcendental(coxName(iteration, e, "L"), Share{s, coxName(iteration, e, "R")}); err != nil {
				return err
			}
		}
		return nil
	})
	names := []string{}
	for e := range events {
		for _, kind := range []string{"M0", "M1", "L", "H00", "H01", "H11"} {
			names = append(names, coxName(iteration, e, kind))
		}
	}
	local := exit(names)
	means := [][]cross.LaneShare{chain.IntegerFactors(extract(local, 6, 0)), chain.IntegerFactors(extract(local, 6, 1))}
	convertedMeans := make([][]cross.LaneShare, 2)
	meanAlpha := make([][]uint64, 2)
	for j := range convertedMeans {
		convertedMeans[j], meanAlpha[j] = convertInts(extract(local, 6, j))
	}
	var information [2][2]float64
	Irat := make(fixed.Matrix, 2)
	for j := range Irat {
		Irat[j] = make([]*big.Rat, 2)
	}
	index := 3
	for j := 0; j < 2; j++ {
		for k := j; k < 2; k++ {
			v, a := convertInts(extract(local, 6, index))
			label := fmt.Sprintf("exact/H%d%d", j, k)
			h := chain.Product(t, v, inverseFactors, a, bound, label, label)
			outer := chain.Product(t, convertedMeans[j], means[k], meanAlpha[j], bound, fmt.Sprint("exact/mean", j), fmt.Sprintf("exact/outer%d%d", j, k))
			z := new(big.Rat).SetFrac(new(big.Int).Sub(h, outer), pow2(2*exactFraction))
			Irat[j][k], Irat[k][j] = new(big.Rat).Set(z), new(big.Rat).Set(z)
			information[j][k], information[k][j] = toFloat(z), toFloat(z)
			index++
		}
	}
	v, a := convertInts(extract(local, 6, 2))
	log := chain.Product(t, v, publicOne(E), a, bound, "exact/log", "exact/log")
	likelihood := new(big.Rat).Neg(new(big.Rat).SetFrac(log, pow2(exactFraction)))
	for j := 0; j < 2; j++ {
		likelihood.Add(likelihood, new(big.Rat).Mul(new(big.Rat).SetFloat64(beta[j]), new(big.Rat).SetInt(eventTotals[j])))
	}
	inverse := inverse2(information)
	se := []float64{math.Sqrt(inverse[0][0]), math.Sqrt(inverse[1][1])}
	certificate, budgets := coxCertificate(t, momentRows, int64(E), p, iteration, E, Irat, ratMatrix(inverse), scoreRat, likelihood, inverseError, se, momentError, big.NewRat(2, 1))
	backend := D.Backend
	if backend == "" {
		backend = "MASCOT"
	}
	return map[string]any{"newton_steps": newtonSchedule, "coefficients": beta, "se": se, "loglik": toFloat(likelihood), "passes": iteration + 1, "owners": owners, "ties": "exact", "events": E, "fraction": exactFraction, "field_bits": runner.sessions[0].field.prime.BitLen(), "certificate": certificate, "certificate_upper": map[string]float64{"coefficient": math.Nextafter(toFloat(certificate.Coefficient), math.Inf(1)), "se": math.Nextafter(toFloat(certificate.StandardError), math.Inf(1)), "loglik": math.Nextafter(toFloat(certificate.Objective), math.Inf(1))}, "evaluation_bounds": budgets, "recurrence_moment_error": momentError.RatString(), "chain": chain.Measurement(), "engine_peer_bytes": runner.count.Bytes, "engine_rounds": runner.count.Rounds, "wall_seconds": time.Since(start).Seconds(), "final_mean_products": 2 * E, "final_information_passes": 1, "cold_reciprocals": 0, "production_release": false, "test_dealer_entry": true, "preprocessing": map[string]any{"backend": backend, "bit_backend": "arithmetic", "dealer_entry_only": backend != "dealer"}, "scope": "synthetic exact Cox; two-column, tie size at most two, public predictor band 1/2; no production admission"}
}
