//go:build dsvert_p5_test

package mpc

// Synthetic end-to-end Breslow fixture. Only the test dealer sees clear chain
// entries; the online engine receives authenticated shares. No registered
// method, generic circuit endpoint, or production entry calls this file.
import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"math/bits"
	"os"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

const coxFraction uint = 64
const coxPasses = 64

// The final whole-fit certificate still decides whether the numerical result
// meets the 1e-8 contract; this stopping threshold avoids unneeded score passes.
const coxScoreTolerance = 1e-10

type coxData struct {
	Start                []int64
	Ties                 string
	X                    [][]int64
	Time, Status, Strata []int64
	Owners               int
	Backend, BitBackend  string
}
type coxEvent struct {
	time, stratum int64
	deaths        int64
	risk          []bool
	weight        []int64
	divisor       int64
}
type coxRunner struct {
	sessions  []*Session
	desk      *integerDealer
	rounds    chan memoryRound
	cancel    chan struct{}
	done      chan struct{}
	count     binaryCounter
	closeOnce sync.Once
}

func newCoxRunner(t *testing.T, p Plan, backend, bits string) *coxRunner {
	t.Helper()
	r := &coxRunner{rounds: make(chan memoryRound, len(p.Owners)), cancel: make(chan struct{}), done: make(chan struct{})}
	r.desk = &integerDealer{items: map[string]map[string][]LocalMaterial{}, clear: map[string]*big.Int{}}
	for _, owner := range p.Owners {
		relay, journal := &memoryRelay{owner, p.Owners, r.rounds, r.cancel}, &memoryJournal{}
		var preprocessing Backend = NewMASCOTForPlan(p, relay, journal)
		if bits == "edabits" {
			preprocessing = NewMASCOTEdaBits(relay, journal)
		}
		if m, ok := preprocessing.(*mascot); ok {
			m.bitBatch = os.Getenv("DSVERT_P5_BIT_BATCH") == "1"
		}
		if backend == "dealer" {
			preprocessing = &integerDealerOwner{r.desk, owner}
		}
		s, e := NewOnline(p, owner, relay, journal, preprocessing)
		if e != nil {
			t.Fatal(e)
		}
		r.sessions = append(r.sessions, s)
	}
	r.desk.sessions = r.sessions
	go func() {
		defer close(r.done)
		pending := []memoryRound{}
		for {
			select {
			case <-r.cancel:
				return
			case v := <-r.rounds:
				pending = append(pending, v)
				if len(pending) == len(p.Owners) {
					// Every owner is at the same completed exchange boundary.
					// Resident benchmarks may pause even during a long refill.
					coxSegment(t)
					r.count.Rounds++
					for _, to := range pending {
						messages := map[string][]byte{}
						for _, from := range pending {
							messages[from.owner] = from.out[to.owner]
							if from.owner != to.owner {
								r.count.Bytes += uint64(len(from.out[to.owner]))
							}
						}
						to.reply <- messages
					}
					pending = nil
				}
			}
		}
	}()
	t.Cleanup(r.Close)
	return r
}
func (r *coxRunner) Close() {
	r.closeOnce.Do(func() {
		close(r.cancel)
		<-r.done
		for _, s := range r.sessions {
			s.Close()
		}
	})
}
func (r *coxRunner) run(t *testing.T, run func(int, *Session) error) {
	t.Helper()
	coxSegment(t)
	var wg sync.WaitGroup
	err := make(chan error, len(r.sessions))
	for i, s := range r.sessions {
		wg.Add(1)
		go func(i int, s *Session) { defer wg.Done(); err <- run(i, s) }(i, s)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	if os.Getenv("DSVERT_P5_SEGMENT_ROOT") != "" {
		// The external per-segment watchdog also covers long preprocessing
		// calls. A wall timer here would include intentional paused residence.
		<-done
	} else {
		select {
		case <-done:
		case <-time.After(850 * time.Second):
			t.Fatal("Cox owner step timed out")
		}
	}
	for i := range r.sessions {
		_ = i
		if e := <-err; e != nil {
			t.Fatal(e)
		}
	}
}
func (r *coxRunner) entry(t *testing.T, name string, x *big.Int) {
	t.Helper()
	w := r.sessions[0].wires[name]
	b, _ := new(big.Int).SetString(w.Bound, 10)
	if new(big.Int).Abs(x).Cmp(b) > 0 {
		t.Fatal("dealer entry bound")
	}
	if w.Minimum != "" {
		lo, _ := new(big.Int).SetString(w.Minimum, 10)
		if x.Cmp(lo) < 0 {
			t.Fatal("dealer positive entry bound")
		}
	}
	parts := r.desk.share(x)
	for _, s := range r.sessions {
		v, e := s.local(parts[s.owner])
		if e != nil {
			t.Fatal(e)
		}
		s.store(name, v)
	}
}
func coxName(pass, event int, kind string) string {
	return fmt.Sprintf("p%d/e%d/%s", pass, event, kind)
}

func coxNewtonMax(fraction uint) uint {
	if fraction > 64 {
		return 6
	}
	return 5
}
func coxNewtonBand(steps, fraction uint) *big.Rat {
	if steps == coxNewtonMax(fraction) {
		return big.NewRat(4, 3)
	}
	bits := (fraction + 16 + (1 << steps) - 1) / (1 << steps)
	if fraction == 64 {
		bits = []uint{0, 26, 13, 7, 4}[steps]
	}
	return new(big.Rat).Add(big.NewRat(1, 1), fixed.ULP(bits))
}
func coxNewtonName(pass, event int, steps uint) string {
	return coxName(pass, event, fmt.Sprintf("A/steps%d", steps))
}

// Select only among schedules already fixed in the plan. The exact public
// coefficient difference bounds the predictor change. exp(d)<=1+d+d²/(2(1-d))
// for 0<=d<1. Entry uncertainty adds at most 24e to either denominator ratio:
// true R>=1/9, entered R>=1/10, and the true ratio is below 4/3.
func coxNewtonChoice(t *testing.T, before, after []float64, momentRows int, precision ...uint) uint {
	fraction := coxFraction
	if len(precision) > 0 {
		fraction = precision[0]
	}
	e := new(big.Rat).Mul(big.NewRat(int64(7*momentRows+1), 1), fixed.ULP(fraction))
	return coxNewtonChoiceAt(t, before, after, 1, e, fraction)
}

// Entry error is linear in the public moment-row bound, then multiplied by
// another moment bound in the reciprocal-based score. Two extra fractional
// bits per doubling keep this n^2 roundoff charge below the 64-row baseline.
// The actual final conditioning and whole-fit certificate still decide the fit.
func coxPrecision(momentRows int) uint {
	if momentRows <= 64 {
		return coxFraction
	}
	return coxFraction + 2*uint(bits.Len(uint(momentRows-1))-6)
}
func coxNewtonChoiceAt(t *testing.T, before, after []float64, degree uint, entryError *big.Rat, fraction uint) uint {
	t.Helper()
	d := new(big.Rat)
	for j := range before {
		x := new(big.Rat).Sub(new(big.Rat).SetFloat64(after[j]), new(big.Rat).SetFloat64(before[j]))
		d.Add(d, new(big.Rat).Abs(x))
	}
	d.Mul(d, new(big.Rat).SetInt64(int64(degree)))
	if d.Cmp(big.NewRat(1, 2)) >= 0 {
		t.Fatal("Cox public step exceeds compiled bands")
	}
	if entryError.Sign() < 0 || entryError.Cmp(big.NewRat(1, 90)) >= 0 {
		t.Fatal("Cox entry uncertainty exceeds the positive band")
	}
	c := new(big.Rat).Add(big.NewRat(1, 1), d)
	c.Add(c, new(big.Rat).Quo(new(big.Rat).Mul(d, d), new(big.Rat).Mul(big.NewRat(2, 1), new(big.Rat).Sub(big.NewRat(1, 1), d))))
	c.Add(c, new(big.Rat).Mul(big.NewRat(24, 1), entryError))
	for steps := uint(1); steps <= coxNewtonMax(fraction); steps++ {
		if c.Cmp(coxNewtonBand(steps, fraction)) <= 0 {
			return steps
		}
	}
	t.Fatal("Cox public change and entry errors exceed compiled bands")
	return 0
}

func TestCoxPublicNewtonChoice(t *testing.T) {
	for _, tc := range []struct {
		delta float64
		steps uint
	}{{.25, 5}, {.04, 4}, {.003, 3}, {1e-5, 2}, {1e-9, 1}} {
		if got := coxNewtonChoice(t, []float64{0, 0}, []float64{tc.delta, 0}, 24); got != tc.steps {
			t.Fatalf("public Newton schedule: got %d want %d", got, tc.steps)
		}
	}
	for _, tc := range []struct {
		delta float64
		steps uint
	}{{.125, 6}, {.02, 5}, {.001, 4}, {1e-5, 3}, {1e-9, 2}, {1e-15, 1}} {
		if got := coxNewtonChoiceAt(t, []float64{0, 0}, []float64{tc.delta, 0}, 2, fixed.ULP(72), 72); got != tc.steps {
			t.Fatalf("subset Newton schedule: got %d want %d", got, tc.steps)
		}
	}
}

func coxPlan(t *testing.T, n, e, owners int, precision ...uint) Plan {
	t.Helper()
	fraction := coxFraction
	if len(precision) > 0 {
		fraction = precision[0]
	}
	p := testPlan(owners)
	p.MemoryBytes = 256 << 20
	p.Wires = nil
	p.Exits = nil
	p.Releases = nil
	p.Family = "synthetic-breslow-C-B"
	S := pow2(fraction)
	var logBound, logError string
	for pass := 0; pass < coxPasses; pass++ {
		for event := 0; event < e; event++ {
			name := func(kind string) string { return coxName(pass, event, kind) }
			in := Wire{Name: name("R"), Op: "input", Owner: p.Owners[len(p.Owners)-1], Fraction: fraction, Bound: new(big.Int).Mul(big.NewInt(int64(9*n)), S).String(), Minimum: new(big.Int).Quo(S, big.NewInt(9)).String()}
			p.Wires = append(p.Wires, in)
			inverse := Wire{Name: name("A"), Op: "input", Owner: p.Owners[len(p.Owners)-1], Fraction: fraction, Bound: new(big.Int).Mul(big.NewInt(16), S).String()}
			if pass > 0 {
				inverse.Op = "newton"
				inverse.Inputs = []string{in.Name, coxName(pass-1, event, "A")}
				// Each public step has ||delta beta||_1 <= 1/4 and |x_j|<=1.
				// exp(1/4) < 4/3; positive Breslow/Efron risk weights preserve
				// this ratio, including fixed strata and start-stop masks.
				inverse.ChangeBound = "4/3"
				inverse.Steps = 5
				if fraction > 64 {
					inverse.Steps = 6
				}
				inverse.ErrorBound = "1/1000000000000"
			}
			if pass > 0 {
				for steps := uint(1); steps <= coxNewtonMax(fraction); steps++ {
					variant := inverse
					variant.Name, variant.Steps, variant.ChangeBound = coxNewtonName(pass, event, steps), steps, coxNewtonBand(steps, fraction).RatString()
					p.Wires = append(p.Wires, variant)
				}
				// The fixture compiler copies the chosen authenticated value and
				// its numerical certificate into this canonical continuation slot.
				inverse.Op, inverse.Inputs, inverse.Steps, inverse.ChangeBound = "input", nil, 0, ""
			}
			p.Wires = append(p.Wires, inverse)
			p.Exits = append(p.Exits, inverse.Name)
			for j := 0; j < 2; j++ {
				g := Wire{Name: name(fmt.Sprint("G", j)), Op: "input", Owner: p.Owners[len(p.Owners)-1], Fraction: fraction, Bound: new(big.Int).Mul(big.NewInt(int64(9*n)), S).String()}
				product := Wire{Name: name(fmt.Sprint("GA", j)), Op: "mul", Inputs: []string{g.Name, inverse.Name}, Fraction: 2 * fraction, Bound: new(big.Int).Mul(new(big.Int).Mul(big.NewInt(int64(144*n)), S), S).String()}
				b, _ := new(big.Int).SetString(product.Bound, 10)
				mean := Wire{Name: name(fmt.Sprint("M", j)), Op: "truncpr", Inputs: []string{product.Name}, Fraction: fraction, Drop: fraction, IntegerBits: uint(b.BitLen() + 2), Bound: new(big.Int).Mul(big.NewInt(int64(144*n+1)), S).String()}
				p.Wires = append(p.Wires, g, product, mean)
				p.Exits = append(p.Exits, mean.Name)
			}
			log := Wire{Name: name("L"), Op: "log", Inputs: []string{in.Name}, Fraction: fraction, Steps: 9, Terms: 32}
			if logBound == "" {
				graph, err := transcendentalGraph(in, log, p.MemoryBytes)
				if err != nil {
					t.Fatal(err)
				}
				logBound = graph.bound(graph.output).IntegerBound().String()
				logError = graph.bound(graph.output).Error().RatString()
				p.MemoryBytes = coxEdaMemory(in, p.Wires[len(p.Wires)-1].IntegerBits, graph, len(p.Owners), p.MaskBits)
			}
			log.Bound, log.ErrorBound = logBound, logError
			p.Wires = append(p.Wires, log)
			p.Exits = append(p.Exits, log.Name)
		}
	}
	sized, err := p.WithSizedField()
	if err != nil {
		t.Fatal(err)
	}
	return sized
}
func roundRat(x *big.Rat, f uint) *big.Int {
	r := new(big.Rat).Mul(x, new(big.Rat).SetInt(pow2(f)))
	r.Add(r, big.NewRat(1, 2))
	q, rem := new(big.Int).QuoRem(r.Num(), r.Denom(), new(big.Int))
	if rem.Sign() < 0 {
		q.Sub(q, big.NewInt(1))
	}
	return q
}
func coxExp(t *testing.T, x *big.Rat, precision ...uint) *big.Int {
	t.Helper()
	fraction := coxFraction
	if len(precision) > 0 {
		fraction = precision[0]
	}
	if new(big.Rat).Abs(x).Cmp(big.NewRat(1, 1)) > 0 {
		t.Fatal("synthetic fixture left its public predictor band")
	}
	v, e := transcendentalReference(x, "exp")
	q := roundRat(v, fraction)
	delta := new(big.Rat).Abs(new(big.Rat).Sub(new(big.Rat).SetFrac(q, pow2(fraction)), v))
	delta.Add(delta, e)
	if delta.Cmp(fixed.ULP(fraction)) > 0 {
		t.Fatal("local exponential enclosure")
	}
	return q
}
func toFloat(x *big.Rat) float64 { v, _ := x.Float64(); return v }
func maxAbs(x []float64) float64 {
	m := 0.
	for _, v := range x {
		m = math.Max(m, math.Abs(v))
	}
	return m
}
func inverse2(a [2][2]float64) [2][2]float64 {
	d := a[0][0]*a[1][1] - a[0][1]*a[1][0]
	return [2][2]float64{{a[1][1] / d, -a[0][1] / d}, {-a[1][0] / d, a[0][0] / d}}
}
func ratMatrix(a [2][2]float64) fixed.Matrix {
	out := make(fixed.Matrix, 2)
	for i := range out {
		out[i] = make([]*big.Rat, 2)
		for j := range out[i] {
			out[i][j] = new(big.Rat).SetFloat64(a[i][j])
		}
	}
	return out
}

func runCoxEngine(t *testing.T, D coxData) map[string]any {
	t.Helper()
	start := time.Now()
	n := len(D.X)
	if D.Owners == 0 {
		D.Owners = 2
	}
	if D.Owners < 2 || D.Owners > 3 {
		t.Fatal("fixture roster")
	}
	owners := D.Owners
	if D.Ties == "" {
		D.Ties = "breslow"
	}
	if D.Ties != "breslow" && D.Ties != "efron" {
		t.Fatal("unimplemented fixture ties")
	}
	if len(D.Start) == 0 {
		D.Start = make([]int64, n)
		for i := range D.Start {
			D.Start[i] = math.MinInt64
		}
	}
	if len(D.Start) != n {
		t.Fatal("start-stop shape")
	}
	if n < 2 || len(D.Time) != n || len(D.Status) != n || len(D.Strata) != n {
		t.Fatal("synthetic Cox data shape")
	}
	events := []coxEvent{}
	seen := map[[2]int64]bool{}
	Dtotal := int64(0)
	for i, x := range D.X {
		if len(x) != 2 || math.Abs(float64(x[0])) > 1 || math.Abs(float64(x[1])) > 1 || D.Status[i] < 0 || D.Status[i] > 1 || D.Start[i] >= D.Time[i] {
			t.Fatal("synthetic Cox input domain")
		}
		Dtotal += D.Status[i]
		key := [2]int64{D.Strata[i], D.Time[i]}
		if D.Status[i] == 1 && !seen[key] {
			events = append(events, coxEvent{time: D.Time[i], stratum: D.Strata[i]})
			seen[key] = true
		}
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].stratum != events[j].stratum {
			return events[i].stratum < events[j].stratum
		}
		return events[i].time < events[j].time
	})
	E := len(events)
	for e := range events {
		events[e].risk = make([]bool, n)
		for i := range D.X {
			events[e].risk[i] = D.Strata[i] == events[e].stratum && D.Time[i] >= events[e].time && D.Start[i] < events[e].time
			if D.Strata[i] == events[e].stratum && D.Time[i] == events[e].time {
				events[e].deaths += D.Status[i]
			}
		}
	}
	for e := range events {
		events[e].weight = make([]int64, n)
		events[e].divisor = 1
		for i, yes := range events[e].risk {
			if yes {
				events[e].weight[i] = 1
			}
		}
	}
	if D.Ties == "efron" {
		expanded := []coxEvent{}
		for _, event := range events {
			for l := int64(0); l < event.deaths; l++ {
				v := event
				v.deaths, v.divisor = 1, event.deaths
				v.weight = make([]int64, n)
				for i, yes := range v.risk {
					if yes {
						v.weight[i] = event.deaths
					}
					if D.Strata[i] == event.stratum && D.Time[i] == event.time && D.Status[i] == 1 {
						v.weight[i] -= l
					}
				}
				expanded = append(expanded, v)
			}
		}
		events = expanded
		E = len(events)
	}
	momentRows := n
	maxWeight := int64(1)
	for _, event := range events {
		for _, weight := range event.weight {
			if weight > maxWeight {
				maxWeight = weight
			}
		}
	}
	momentRows *= int(maxWeight)
	coxFraction := coxPrecision(momentRows)
	plan := coxPlan(t, momentRows, E, D.Owners, coxFraction)
	t.Logf("Cox plan ready: n=%d, events=%d", n, E)
	runner := newCoxRunner(t, plan, D.Backend, D.BitBackend)
	chain := cross.NewSyntheticShares(t, owners, n, pow2(uint(100+int(coxFraction)*owners)))
	bound := pow2(uint(100 + int(coxFraction)*owners))
	S := pow2(coxFraction)
	ones := func(size int) []*big.Int {
		v := make([]*big.Int, size)
		for i := range v {
			v[i] = big.NewInt(1)
		}
		return v
	}
	zeros := func(size int) []*big.Int {
		v := make([]*big.Int, size)
		for i := range v {
			v[i] = new(big.Int)
		}
		return v
	}
	publicOne := func(size int) []cross.LaneShare {
		local := make([][]*big.Int, owners)
		for i := range local {
			local[i] = zeros(size)
		}
		local[owners-1] = ones(size)
		return chain.IntegerFactors(local)
	}
	// The event covariate sum is released once through C; status stays at B.
	eventTotals := make([]*big.Int, 2)
	for j := 0; j < 2; j++ {
		terms := make([][][]*big.Int, n)
		for i := range D.X {
			terms[i] = make([][]*big.Int, owners)
			for owner := range terms[i] {
				terms[i][owner] = []*big.Int{big.NewInt(1)}
			}
			terms[i][j][0].SetInt64(D.X[i][j])
			terms[i][owners-1][0].Mul(terms[i][owners-1][0], big.NewInt(D.Status[i]))
		}
		v, alpha := chain.Convert(t, terms)
		eventTotals[j] = chain.Product(t, v, publicOne(1), alpha, bound, fmt.Sprint("event", j), fmt.Sprint("event", j))
	}
	beta := []float64{0, 0}
	// The objective sums E public risk-set contributions. Use that scale for
	// the initial search preconditioner; the same public step cap, reciprocal
	// bands and final whole-fit certificate still decide the fitted result.
	initialInverse := 1 / float64(E)
	B := [2][2]float64{{initialInverse, 0}, {0, initialInverse}}
	var lastFactors [][]*big.Int
	var inverseFactors []cross.LaneShare
	var scoreRat []*big.Rat
	var reciprocalError *big.Rat
	previousBeta := []float64{0, 0}
	newtonSchedule := []uint{}
	pass := func(iter int, beta []float64) []float64 {
		steps := uint(0)
		if iter > 0 {
			steps = coxNewtonChoice(t, previousBeta, beta, momentRows, coxFraction)
		}
		newtonSchedule = append(newtonSchedule, steps)
		copy(previousBeta, beta)
		chain.ForgetUploads()
		factors := make([][]*big.Int, owners)
		for owner := 0; owner < owners; owner++ {
			// The fixture already admits only {-1,0,1}. Evaluate the same
			// certified public exponentials once, then select each local row's
			// factor. coxMomentTerms copies these read-only integers.
			basis := [3]*big.Int{S, S, S}
			if owner < 2 {
				b := new(big.Rat).SetFloat64(beta[owner])
				basis[0] = coxExp(t, new(big.Rat).Neg(b), coxFraction)
				basis[2] = coxExp(t, b, coxFraction)
			}
			factors[owner] = make([]*big.Int, n)
			for i := range D.X {
				x := int64(0)
				if owner < 2 {
					x = D.X[i][owner]
				}
				factors[owner][i] = basis[x+1]
			}
		}
		riskShares, alpha := chain.Convert(t, coxMomentTerms(D, events, factors, nil, false))
		R := chain.DealerTotalsForTest(t, riskShares, alpha, bound)
		runner.run(t, func(_ int, s *Session) error { return s.Begin(fmt.Sprint("pass", iter)) })
		for e := range events {
			runner.entry(t, coxName(iter, e, "R"), roundRat(new(big.Rat).SetFrac(R[e], pow2(uint(owners)*coxFraction)), coxFraction))
		}
		local := make([][]*big.Int, owners)
		localErrors := make([]*big.Rat, owners)
		names := make([]string, E)
		for e := range events {
			names[e] = coxName(iter, e, "A")
			runner.run(t, func(owner int, s *Session) error {
				name := coxName(iter, e, "A")
				if iter == 0 {
					var input []*big.Int
					if owner == owners-1 {
						input = []*big.Int{roundRat(new(big.Rat).SetFrac(pow2(uint(owners)*coxFraction), R[e]), coxFraction)}
					}
					if _, err := s.Input(s.plan.Owners[owners-1], name, input); err != nil {
						return err
					}
					if s.numeric == nil {
						s.numeric = map[string]numericRange{}
					}
					s.numeric[name] = numericRange{new(big.Rat).Sub(big.NewRat(1, int64(n*n)), fixed.ULP(coxFraction)), new(big.Rat).Add(big.NewRat(1, 1), fixed.ULP(coxFraction)), fixed.ULP(coxFraction), coxName(iter, e, "R")}
				} else {
					chosen := coxNewtonName(iter, e, steps)
					if _, err := s.Newton(chosen, Share{s, coxName(iter, e, "R")}, Share{s, coxName(iter-1, e, "A")}); err != nil {
						return err
					}
					s.store(name, s.values[chosen])
					s.numeric[name] = s.numeric[chosen]
				}
				return nil
			})
			if E >= 100 && (e+1)%25 == 0 {
				t.Logf("Cox pass %d protected reciprocals %d/%d", iter, e+1, E)
			}
		}
		runner.run(t, func(owner int, s *Session) error {
			localErrors[owner] = new(big.Rat)
			for _, name := range names {
				if s.numeric[name].error.Cmp(localErrors[owner]) > 0 {
					localErrors[owner].Set(s.numeric[name].error)
				}
			}
			handles, err := s.ExitIntegers(names)
			if err != nil {
				return err
			}
			local[owner] = make([]*big.Int, E)
			for e, h := range handles {
				local[owner][e], err = h.Factor()
				if err != nil {
					return err
				}
			}
			return nil
		})
		reciprocalError = localErrors[0]
		inverseFactors = chain.IntegerFactors(local)
		lastFactors = factors
		score := make([]float64, 2)
		scoreRat = make([]*big.Rat, 2)
		for j := 0; j < 2; j++ {
			terms := coxMomentTerms(D, events, factors, []int{j}, true)
			v, alpha := chain.Convert(t, terms)
			name := fmt.Sprintf("pass%d/G%d", iter, j)
			total := chain.Product(t, v, inverseFactors, alpha, bound, name, name)
			scoreRat[j] = new(big.Rat).Sub(new(big.Rat).SetInt(eventTotals[j]), new(big.Rat).SetFrac(total, pow2(uint(owners+1)*coxFraction)))
			score[j] = toFloat(scoreRat[j])
		}
		t.Logf("Cox pass %d complete: score infinity norm %.3g", iter, maxAbs(score))
		return score
	}
	current := pass(0, beta)
	iteration := 0
	for maxAbs(current) > coxScoreTolerance && iteration+1 < coxPasses {
		step := []float64{B[0][0]*current[0] + B[0][1]*current[1], B[1][0]*current[0] + B[1][1]*current[1]}
		damp := math.Max(1, 4*(math.Abs(step[0])+math.Abs(step[1])))
		for j := range step {
			step[j] /= damp
			beta[j] += step[j]
		}
		iteration++
		next := pass(iteration, beta)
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
		} else {
			B = [2][2]float64{{initialInverse, 0}, {0, initialInverse}}
		}
		current = next
	}
	if maxAbs(current) > coxScoreTolerance {
		t.Fatal("protected score-only fit did not converge")
	}
	// Final E*p means and E logs stay protected; second moments never enter.
	runner.run(t, func(_ int, s *Session) error { return s.Begin("final") })
	lastG := make([][]*big.Int, 2)
	for j := range lastG {
		shares, alpha := chain.Convert(t, coxMomentTerms(D, events, lastFactors, []int{j}, false))
		lastG[j] = chain.DealerTotalsForTest(t, shares, alpha, bound)
	}
	for e := range events {
		for j := 0; j < 2; j++ {
			runner.entry(t, coxName(iteration, e, fmt.Sprint("G", j)), roundRat(new(big.Rat).SetFrac(lastG[j][e], pow2(uint(owners)*coxFraction)), coxFraction))
		}
	}
	final := make([][]*big.Int, owners)
	names := []string{}
	for e := range events {
		for j := 0; j < 2; j++ {
			names = append(names, coxName(iteration, e, fmt.Sprint("M", j)))
		}
		names = append(names, coxName(iteration, e, "L"))
		runner.run(t, func(owner int, s *Session) error {
			for j := 0; j < 2; j++ {
				g, a := Share{s, coxName(iteration, e, fmt.Sprint("G", j))}, Share{s, coxName(iteration, e, "A")}
				prod, err := s.Mul(coxName(iteration, e, fmt.Sprint("GA", j)), g, a)
				if err != nil {
					return err
				}
				name := coxName(iteration, e, fmt.Sprint("M", j))
				if _, err = s.TruncPr(name, prod); err != nil {
					return err
				}
			}
			name := coxName(iteration, e, "L")
			if _, err := s.Transcendental(name, Share{s, coxName(iteration, e, "R")}); err != nil {
				return err
			}
			return nil
		})
		if E >= 100 && (e+1)%25 == 0 {
			t.Logf("Cox final protected moments %d/%d", e+1, E)
		}
	}
	runner.run(t, func(owner int, s *Session) error {
		handles, err := s.ExitIntegers(names)
		if err != nil {
			return err
		}
		for _, h := range handles {
			x, err := h.Factor()
			if err != nil {
				return err
			}
			final[owner] = append(final[owner], x)
		}
		return nil
	})
	means := make([][]cross.LaneShare, 2)
	weighted := make([][]cross.LaneShare, 3)
	alphas := make([][]uint64, 3)
	for j := 0; j < 3; j++ {
		local := make([][]*big.Int, owners)
		for owner := 0; owner < owners; owner++ {
			for e := range events {
				local[owner] = append(local[owner], final[owner][3*e+j])
			}
		}
		if j < 2 {
			means[j] = chain.IntegerFactors(local)
		}
		terms := make([][][]*big.Int, owners)
		for source := range terms {
			terms[source] = make([][]*big.Int, owners)
			for owner := range terms[source] {
				terms[source][owner] = ones(E)
			}
			terms[source][source] = local[source]
			for e, event := range events {
				terms[source][owners-1][e] = new(big.Int).Mul(terms[source][owners-1][e], big.NewInt(event.deaths))
			}
		}
		weighted[j], alphas[j] = chain.Convert(t, terms)
	}
	var information [2][2]float64
	Irat := make(fixed.Matrix, 2)
	for i := range Irat {
		Irat[i] = make([]*big.Rat, 2)
	}
	for j := 0; j < 2; j++ {
		for k := j; k < 2; k++ {
			v, alpha := chain.Convert(t, coxMomentTerms(D, events, lastFactors, []int{j, k}, true))
			name := fmt.Sprintf("final/H%d%d", j, k)
			h := chain.Product(t, v, inverseFactors, alpha, bound, name, name)
			o := chain.Product(t, weighted[j], means[k], alphas[j], bound, fmt.Sprint("weighted", j), fmt.Sprintf("outer%d%d", j, k))
			r := new(big.Rat).Sub(new(big.Rat).SetFrac(h, pow2(uint(owners+1)*coxFraction)), new(big.Rat).SetFrac(o, pow2(2*coxFraction)))
			Irat[j][k], Irat[k][j] = new(big.Rat).Set(r), new(big.Rat).Set(r)
			information[j][k], information[k][j] = toFloat(r), toFloat(r)
		}
	}
	logTotal := chain.Product(t, weighted[2], publicOne(E), alphas[2], bound, "weighted-log", "likelihood")
	likelihood := new(big.Rat).Neg(new(big.Rat).SetFrac(logTotal, S))
	correction := new(big.Int)
	for _, event := range events {
		if event.divisor > 1 {
			v, err := transcendentalReference(big.NewRat(event.divisor, 1), "log")
			if err.Cmp(fixed.ULP(coxFraction)) > 0 {
				t.Fatal("Efron constant enclosure")
			}
			correction.Add(correction, roundRat(v, coxFraction))
		}
	}
	if correction.Sign() != 0 {
		terms := make([][]*big.Int, owners)
		for i := range terms {
			terms[i] = ones(1)
		}
		terms[owners-1][0] = correction
		v, alpha := chain.Convert(t, [][][]*big.Int{terms})
		total := chain.Product(t, v, publicOne(1), alpha, bound, "efron-constant", "efron-log")
		likelihood.Add(likelihood, new(big.Rat).SetFrac(total, S))
	}
	for j := 0; j < 2; j++ {
		likelihood.Add(likelihood, new(big.Rat).Mul(new(big.Rat).SetFloat64(beta[j]), new(big.Rat).SetInt(eventTotals[j])))
	}
	inverse := inverse2(information)
	se := []float64{math.Sqrt(inverse[0][0]), math.Sqrt(inverse[1][1])}
	certificate, budgets := coxCertificate(t, momentRows, Dtotal, plan, iteration, E, Irat, ratMatrix(inverse), scoreRat, likelihood, reciprocalError, se)
	return map[string]any{"newton_steps": newtonSchedule, "certificate_upper": map[string]float64{
		"coefficient": math.Nextafter(toFloat(certificate.Coefficient), math.Inf(1)),
		"se":          math.Nextafter(toFloat(certificate.StandardError), math.Inf(1)),
		"loglik":      math.Nextafter(toFloat(certificate.Objective), math.Inf(1))}, "coefficients": beta, "se": se, "loglik": toFloat(likelihood), "passes": iteration + 1, "owners": owners, "ties": D.Ties, "events": E, "fraction": coxFraction, "field_bits": runner.sessions[0].field.prime.BitLen(), "certificate": certificate, "evaluation_bounds": budgets, "wall_seconds": time.Since(start).Seconds(), "chain": chain.Measurement(), "engine_peer_bytes": runner.count.Bytes, "engine_rounds": runner.count.Rounds, "final_mean_products": 2 * E, "final_information_passes": 1, "cold_reciprocals": 0, "production_release": false, "test_dealer_entry": true, "preprocessing": map[string]any{"backend": func() string {
		if D.Backend == "dealer" {
			return "dealer"
		}
		return "MASCOT"
	}(), "bit_backend": func() string {
		if D.BitBackend != "" {
			return D.BitBackend
		}
		return DefaultBitBackend(plan)
	}(), "dealer_entry_only": D.Backend != "dealer", "ot_extension": measuredOT(), "batched_random_bits": os.Getenv("DSVERT_P5_BIT_BATCH") == "1"}, "scope": "synthetic Cox numerical fit; no production admission or entry"}
}

func coxMomentTerms(D coxData, events []coxEvent, factors [][]*big.Int, columns []int, weighted bool) [][][]*big.Int {
	owners := len(factors)
	terms := make([][][]*big.Int, len(D.X))
	for i := range terms {
		terms[i] = make([][]*big.Int, owners)
		for owner := 0; owner < owners; owner++ {
			terms[i][owner] = make([]*big.Int, len(events))
			for e, event := range events {
				v := new(big.Int).Set(factors[owner][i])
				for _, j := range columns {
					if owner == j {
						v.Mul(v, big.NewInt(D.X[i][j]))
					}
				}
				if owner == owners-1 {
					v.Mul(v, big.NewInt(event.weight[i]))
					if weighted {
						v.Mul(v, big.NewInt(event.deaths))
					}
				}
				terms[i][owner][e] = v
			}
		}
	}
	return terms
}

func coxCertificate(t *testing.T, n int, deaths int64, plan Plan, pass, E int, I, inverse fixed.Matrix, score []*big.Rat, objective, arithmeticInverseError *big.Rat, se []float64, extra ...*big.Rat) (fixed.Certificate, map[string]string) {
	t.Helper()
	cert, budgets := coxCertificateBounds(t, n, deaths, plan, pass, E, I, inverse, score, objective, arithmeticInverseError, se, extra...)
	if !cert.Complete || !cert.Pass {
		t.Fatalf("whole-fit numerical certificate did not pass: coefficient=%g SE=%g objective=%g", toFloat(cert.Coefficient), toFloat(cert.StandardError), toFloat(cert.Objective))
	}
	return cert, budgets
}

func coxCertificateBounds(t *testing.T, n int, deaths int64, plan Plan, pass, E int, I, inverse fixed.Matrix, score []*big.Rat, objective, arithmeticInverseError *big.Rat, se []float64, extra ...*big.Rat) (fixed.Certificate, map[string]string) {
	t.Helper()
	coxFraction := plan.Wires[0].Fraction
	xBound := big.NewRat(1, 1)
	if len(extra) > 1 {
		xBound = extra[1]
	}
	mul := func(a, b *big.Rat) *big.Rat { return new(big.Rat).Mul(a, b) }
	add := func(a, b *big.Rat) *big.Rat { return new(big.Rat).Add(a, b) }
	u := fixed.ULP(coxFraction)
	N := big.NewRat(int64(n), 1)
	D := big.NewRat(deaths, 1)
	// Each local exp is <=3 with error <=u. Their product error is <=7u.
	rowError := mul(big.NewRat(7, 1), u)
	momentError := mul(N, rowError)
	if len(extra) > 0 && extra[0].Cmp(momentError) > 0 {
		momentError.Set(extra[0])
	}
	entryError := add(momentError, u)
	// R>=1/9. Quantized R>=1/10; the reciprocal perturbation is <=90*error_R.
	inverseError := add(arithmeticInverseError, mul(big.NewRat(90, 1), entryError))
	Gmax := mul(big.NewRat(9, 1), N)
	scoreError := mul(D, add(mul(big.NewRat(10, 1), momentError), mul(add(Gmax, momentError), inverseError)))
	meanError := add(u, add(mul(big.NewRat(10, 1), entryError), mul(add(Gmax, entryError), inverseError)))
	// Exact risk-set means lie in [-1,1]. Infinity matrix norm has two entries.
	matrixError := mul(big.NewRat(2, 1), add(scoreError, mul(D, add(mul(mul(big.NewRat(2, 1), xBound), meanError), mul(meanError, meanError)))))
	logError := new(big.Rat)
	for _, w := range plan.Wires {
		if w.Name == coxName(pass, 0, "L") {
			logError.SetString(w.ErrorBound)
		}
	}
	objectiveError := mul(D, add(logError, mul(big.NewRat(10, 1), entryError)))
	enclosure, err := fixed.BreslowCertificate(I, inverse, score, matrixError, scoreError, objectiveError, xBound, D, big.NewRat(1, 100000000))
	if err != nil {
		t.Fatal(err)
	}
	// The first whole-ball certificate encloses the root. Re-certify on twice
	// its proven distance to avoid charging an arbitrary larger ball to SEs.
	radius := new(big.Rat).Mul(big.NewRat(2, 1), enclosure.Root.Coefficient)
	if radius.Sign() == 0 {
		radius = fixed.ULP(coxFraction)
	}
	enclosure, err = fixed.BreslowCertificate(I, inverse, score, matrixError, scoreError, objectiveError, xBound, D, radius)
	if err != nil {
		t.Fatal(err)
	}
	// Exact binary64 conversion error. For each displayed square root z>0,
	// |z-sqrt(v)| = |z*z-v|/(z+sqrt(v)) <= |z*z-v|/z.
	objectiveRounding := new(big.Rat).Abs(new(big.Rat).Sub(new(big.Rat).SetFloat64(toFloat(objective)), objective))
	seRounding := new(big.Rat)
	for i, v := range se {
		z := new(big.Rat).SetFloat64(v)
		if z == nil || z.Sign() <= 0 {
			t.Fatal("invalid displayed standard error")
		}
		error := new(big.Rat).Quo(new(big.Rat).Abs(new(big.Rat).Sub(mul(z, z), inverse[i][i])), z)
		if error.Cmp(seRounding) > 0 {
			seRounding.Set(error)
		}
	}
	total := fixed.ErrorComponent{Coefficient: enclosure.Root.Coefficient, StandardError: add(enclosure.Root.StandardError, seRounding), Objective: add(enclosure.Objective, objectiveRounding)}
	components := map[string]fixed.ErrorComponent{}
	// Every category receives the complete propagated bound. This deliberately
	// overcounts sevenfold, avoiding an unproved split of the nonlinear error.
	for _, name := range []string{"input-quantization", "local-factor-evaluation", "chain-reduction", "mpc-arithmetic", "approximation", "solver-conditioning", "release-conversion"} {
		components[name] = total
	}
	cert, err := fixed.Assemble(components, new(big.Rat).Abs(new(big.Rat).SetFloat64(toFloat(objective))))
	if err != nil {
		t.Fatal(err)
	}
	budgets := map[string]string{"local_factor": u.RatString(), "risk_entry": entryError.RatString(), "reciprocal": inverseError.RatString(), "score": scoreError.RatString(), "matrix_infinity": matrixError.RatString(), "loglik_evaluation": objectiveError.RatString(), "coverage": "sevenfold full propagated bound; exact integer inputs and exact chain arithmetic"}
	return cert, budgets
}
func TestCoxEngineFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_COX_INPUT")
	if path == "" {
		t.Skip("explicit synthetic Cox engine fixture")
	}
	input, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var data coxData
	if err = decodeDesignFixture(input, &data); err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if data.Ties == "exact" {
		result = runExactCox(t, data)
	} else {
		result = runCoxEngine(t, data)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("DSVERT_P5_COX_OUTPUT") == "" {
		t.Fatal(errors.New("missing synthetic output"))
	}
	if err = os.WriteFile(os.Getenv("DSVERT_P5_COX_OUTPUT"), encoded, 0600); err != nil {
		t.Fatal(err)
	}
}
