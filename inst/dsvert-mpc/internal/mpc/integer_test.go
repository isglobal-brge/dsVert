package mpc

import (
	"errors"
	"fmt"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

// Test-only correlated material; no production endpoint or constructor can
// select this dealer. Every owner consumes its own part once.
type integerDealer struct {
	mu       sync.Mutex
	sessions []*Session
	items    map[string]map[string][]LocalMaterial
	clear    map[string]*big.Int
}
type integerDealerOwner struct {
	desk  *integerDealer
	owner string
}

func (d *integerDealerOwner) Init(Plan, string, *big.Int) error { return nil }
func (d *integerDealerOwner) Close()                            {}
func (d *integerDealer) share(x *big.Int) map[string]LocalMaterial {
	f := d.sessions[0].field
	alpha := new(big.Int)
	for _, s := range d.sessions {
		alpha = f.add(alpha, s.alpha)
	}
	x = f.normalize(x)
	mac := f.mul(alpha, x)
	out := map[string]LocalMaterial{}
	for i, s := range d.sessions {
		a, b := x, mac
		if i < len(d.sessions)-1 {
			a, _ = f.random()
			b, _ = f.random()
		}
		out[s.owner] = LocalMaterial{new(big.Int).Set(a), new(big.Int).Set(b)}
		x = f.sub(x, a)
		mac = f.sub(mac, b)
	}
	return out
}
func (d *integerDealerOwner) take(id, kind string, width uint) ([]LocalMaterial, *big.Int, error) {
	d.desk.mu.Lock()
	defer d.desk.mu.Unlock()
	q := d.desk
	f := q.sessions[0].field
	if q.items[id] == nil {
		q.items[id] = map[string][]LocalMaterial{}
		var values []*big.Int
		switch kind {
		case "mask":
			x, _ := f.random()
			q.clear[id] = new(big.Int).Set(x)
			values = []*big.Int{x}
		case "triple":
			a, _ := f.random()
			b, _ := f.random()
			values = []*big.Int{a, b, f.mul(a, b)}
		case "bits":
			for i := uint(0); i < width; i++ {
				x, _ := f.random()
				values = append(values, new(big.Int).SetUint64(uint64(x.Bit(0))))
			}
		}
		for _, v := range values {
			for owner, part := range q.share(v) {
				q.items[id][owner] = append(q.items[id][owner], part)
			}
		}
	}
	v, ok := q.items[id][d.owner]
	if !ok {
		return nil, nil, errors.New("test preprocessing reused")
	}
	delete(q.items[id], d.owner)
	var clear *big.Int
	if q.clear[id] != nil {
		clear = new(big.Int).Set(q.clear[id])
	}
	return v, clear, nil
}
func (d *integerDealerOwner) Mask(id, owner string) (LocalMaterial, *big.Int, error) {
	v, c, e := d.take(id, "mask", 0)
	if e != nil {
		return LocalMaterial{}, nil, e
	}
	if owner != d.owner {
		c = nil
	}
	return v[0], c, nil
}
func (d *integerDealerOwner) Triple(id string) ([3]LocalMaterial, error) {
	v, _, e := d.take(id, "triple", 0)
	if e != nil {
		return [3]LocalMaterial{}, e
	}
	return [3]LocalMaterial{v[0], v[1], v[2]}, nil
}
func (d *integerDealerOwner) RandomBits(id string, width uint) ([]LocalMaterial, error) {
	v, _, e := d.take(id, "bits", width)
	return v, e
}

func numericFixture(t *testing.T, p Plan, run func(int, *Session) ([][]byte, error)) [][]*big.Int {
	t.Helper()
	k := len(p.Owners)
	rounds := make(chan memoryRound, k)
	cancel := make(chan struct{})
	done := make(chan error, k)
	defer close(cancel)
	desk := &integerDealer{items: map[string]map[string][]LocalMaterial{}, clear: map[string]*big.Int{}}
	sessions := make([]*Session, k)
	output := make([][][]byte, k)
	for i, owner := range p.Owners {
		var err error
		sessions[i], err = NewOnline(p, owner, &memoryRelay{owner, p.Owners, rounds, cancel}, &memoryJournal{}, &integerDealerOwner{desk, owner})
		if err != nil {
			t.Fatal(err)
		}
		defer sessions[i].Close()
	}
	desk.sessions = sessions
	for i, s := range sessions {
		go func(i int, s *Session) { var e error; output[i], e = run(i, s); done <- e }(i, s)
	}
	completed := 0
	pending := []memoryRound{}
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	for completed < k {
		select {
		case e := <-done:
			completed++
			if e != nil {
				t.Fatal(e)
			}
		case r := <-rounds:
			pending = append(pending, r)
			if len(pending) == k {
				for _, to := range pending {
					messages := map[string][]byte{}
					for _, from := range pending {
						if from.step != to.step {
							t.Fatal("numeric fixture schedule differs")
						}
						messages[from.owner] = from.out[to.owner]
					}
					to.reply <- messages
				}
				pending = nil
			}
		case <-timer.C:
			t.Fatal("numeric fixture stalled")
		}
	}
	out := make([][]*big.Int, len(output[0]))
	for j := range out {
		out[j] = make([]*big.Int, k)
		for i := range sessions {
			out[j][i], _ = sessions[i].field.Decode(output[i][j])
		}
	}
	return out
}

func TestSignedIntegerOperations(t *testing.T) {
	for _, k := range []int{2, 3} {
		for _, x := range []int64{-15, -9, -8, -7, -1, 0, 1, 7, 8, 9, 15} {
			t.Run(fmt.Sprintf("%d/%d", k, x), func(t *testing.T) {
				p := testPlan(k)
				p.Wires = []Wire{{Name: "x", Op: "input", Owner: p.Owners[0], Bound: "15", Fraction: 4},
					{Name: "truncated", Op: "truncpr", Inputs: []string{"x"}, Bound: "2", Fraction: 1, IntegerBits: 5, Drop: 3},
					{Name: "negative", Op: "ltz", Inputs: []string{"x"}, Bound: "1", IntegerBits: 5},
					{Name: "zero", Op: "eqz", Inputs: []string{"x"}, Bound: "1", IntegerBits: 5}}
				p.Releases = []string{"truncated", "negative", "zero"}
				got := numericFixture(t, p, func(i int, s *Session) ([][]byte, error) {
					if e := s.Begin("integer"); e != nil {
						return nil, e
					}
					var clear []*big.Int
					if i == 0 {
						clear = []*big.Int{big.NewInt(x)}
					}
					a, e := s.Input(p.Owners[0], "x", clear)
					if e != nil {
						return nil, e
					}
					if _, e = s.TruncPr("truncated", a[0]); e != nil {
						return nil, e
					}
					if _, e = s.LTZ("negative", a[0]); e != nil {
						return nil, e
					}
					if _, e = s.EQZ("zero", a[0]); e != nil {
						return nil, e
					}
					if e = s.Check("integer"); e != nil {
						return nil, e
					}
					return s.Release(p.Releases)
				})
				f, _ := NewField(testPrime)
				vals := make([]int64, 3)
				for j, row := range got {
					v := new(big.Int)
					for _, part := range row {
						v = f.add(v, part)
					}
					v, _ = f.Signed(v)
					vals[j] = v.Int64()
				}
				errorNumerator := 8*vals[0] - x
				if errorNumerator <= -8 || errorNumerator >= 8 || (vals[1] == 1) != (x < 0) || (vals[2] == 1) != (x == 0) || vals[1] < 0 || vals[1] > 1 || vals[2] < 0 || vals[2] > 1 {
					t.Fatal("exact signed reference differs", x, vals)
				}
			})
		}
	}
}

func TestMASCOTAuthenticatedBits(t *testing.T) {
	for _, k := range []int{2, 3} {
		got := make([][]LocalMaterial, k)
		parallelMASCOT(t, k, func(i int, m *mascot) error { var e error; got[i], e = m.RandomBits("functional", 16); return e }, false)
		f, _ := NewField(testPrime)
		alpha := new(big.Int)
		for i := 0; i < k; i++ {
			alpha.Add(alpha, big.NewInt(int64(i+123)))
		}
		for j := 0; j < 16; j++ {
			x, mac := new(big.Int), new(big.Int)
			for i := 0; i < k; i++ {
				x = f.add(x, got[i][j].X)
				mac = f.add(mac, got[i][j].MAC)
			}
			if (x.Sign() != 0 && x.Cmp(big.NewInt(1)) != 0) || f.mul(alpha, x).Cmp(mac) != 0 {
				t.Fatal("authenticated bit identity differs")
			}
		}
	}
}

func TestDealerColdAndWarmReciprocal(t *testing.T) {
	for _, owners := range []int{2, 3} {
		for shift := -8; shift <= 8; shift++ {
			t.Run(fmt.Sprintf("%d/power%d", owners, shift), func(t *testing.T) {
				const fraction = 40
				p := testPlan(owners)
				p.MemoryBytes = 64 << 20
				minimum := pow2(uint(fraction + shift))
				maximum := pow2(uint(fraction + shift + 1))
				value := new(big.Int).Mul(minimum, big.NewInt(13))
				value.Rsh(value, 3)
				outputBound := pow2(uint(fraction - shift + 1))
				p.Wires = []Wire{{Name: "d", Op: "input", Owner: p.Owners[0], Bound: maximum.String(), Minimum: minimum.String(), Fraction: fraction},
					{Name: "cold", Op: "goldschmidt", Inputs: []string{"d"}, Bound: outputBound.String(), Fraction: fraction, Steps: 4, Power: shift + 1, ErrorBound: "1/100000000"},
					{Name: "warm", Op: "newton", Inputs: []string{"d", "cold"}, Bound: outputBound.String(), Fraction: fraction, Steps: 8, ErrorBound: "1/100000000"}}
				p.Releases = []string{"cold", "warm"}
				got := numericFixture(t, p, func(i int, s *Session) ([][]byte, error) {
					if e := s.Begin("cold-pass"); e != nil {
						return nil, e
					}
					var clear []*big.Int
					if i == 0 {
						clear = []*big.Int{value}
					}
					d, e := s.Input(p.Owners[0], "d", clear)
					if e != nil {
						return nil, e
					}
					cold, e := s.Goldschmidt("cold", d[0])
					if e != nil {
						return nil, e
					}
					if e = s.Check("cold-pass"); e != nil {
						return nil, e
					}
					first, e := s.Release([]string{"cold"})
					if e != nil {
						return nil, e
					}
					// The certified seed survives a checked release, but the next
					// pass needs its own opening echo and MAC check.
					if e = s.Begin("warm-pass"); e != nil {
						return nil, e
					}
					if _, e = s.Newton("warm", d[0], cold); e != nil {
						return nil, e
					}
					if _, e = s.Release([]string{"warm"}); !errors.Is(e, ErrSchedule) {
						return nil, errors.New("warm pass reused the previous check")
					}
					if e = s.Check("warm-pass"); e != nil {
						return nil, e
					}
					last, e := s.Release([]string{"warm"})
					return append(first, last...), e
				})
				f, _ := NewField(testPrime)
				want := new(big.Rat).SetFrac(pow2(fraction), value)
				for _, parts := range got {
					x := new(big.Int)
					for _, v := range parts {
						x = f.add(x, v)
					}
					x, _ = f.Signed(x)
					err := new(big.Rat).Abs(new(big.Rat).Sub(new(big.Rat).SetFrac(x, pow2(fraction)), want))
					if err.Cmp(new(big.Rat).SetFrac64(1, 100000000)) > 0 {
						t.Fatal("reciprocal outside certified tolerance", err)
					}
				}
			})
		}
	}
}

func TestDealerReciprocalSingleWideBand(t *testing.T) {
	for _, owners := range []int{2, 3} {
		for _, point := range []*big.Rat{new(big.Rat).SetFrac64(1, 256), new(big.Rat).SetFrac64(13, 8), new(big.Rat).SetInt64(256)} {
			const fraction = 64
			p := testPlan(owners)
			p.Prime = new(big.Int).Sub(pow2(521), big.NewInt(1)).String()
			p.MemoryBytes = 64 << 20
			p.Wires = []Wire{{Name: "d", Op: "input", Owner: p.Owners[0], Fraction: fraction, Minimum: pow2(fraction - 8).String(), Bound: pow2(fraction + 8).String()},
				{Name: "inverse", Op: "goldschmidt", Inputs: []string{"d"}, Fraction: fraction, Bound: pow2(fraction + 9).String(), Power: 8, Steps: 21, ErrorBound: "1/100000000"}}
			p.Releases = []string{"inverse"}
			x := new(big.Int).Quo(new(big.Int).Mul(point.Num(), pow2(fraction)), point.Denom())
			got := numericFixture(t, p, func(i int, s *Session) ([][]byte, error) {
				if e := s.Begin("wide-band"); e != nil {
					return nil, e
				}
				var clear []*big.Int
				if i == 0 {
					clear = []*big.Int{x}
				}
				d, e := s.Input(p.Owners[0], "d", clear)
				if e != nil {
					return nil, e
				}
				if _, e = s.Goldschmidt("inverse", d[0]); e != nil {
					return nil, e
				}
				if e = s.Check("wide-band"); e != nil {
					return nil, e
				}
				return s.Release(p.Releases)
			})
			f, _ := NewField(p.Prime)
			value := new(big.Int)
			for _, v := range got[0] {
				value = f.add(value, v)
			}
			value, _ = f.Signed(value)
			error := new(big.Rat).Abs(new(big.Rat).Sub(new(big.Rat).SetFrac(value, pow2(fraction)), new(big.Rat).Inv(point)))
			if error.Cmp(new(big.Rat).SetFrac64(1, 100000000)) > 0 {
				t.Fatal("wide-band reciprocal", point, error)
			}
		}
	}
}

func TestDealerWarmReciprocalChangedDenominator(t *testing.T) {
	for _, owners := range []int{2, 3} {
		// exp(1)<4 and exp(4)<64. These public dyadic bands conservatively
		// enclose predictor-change bands 1 and 4; no data chooses the schedule.
		for _, band := range []int{1, 4} {
			shift := 2
			if band == 4 {
				shift = 6
			}
			for _, direction := range []int{-1, 1} {
				const f = 64
				_, residual, err := fixed.NewtonSeed(f, rat2(-shift), rat2(shift+1), new(big.Rat).Sub(fixed.R(1, 2), fixed.R(1, 100000000)), new(big.Rat).Add(fixed.R(1, 1), fixed.R(1, 100000000)))
				if err != nil {
					t.Fatal(err)
				}
				schedule, err := fixed.NewtonSchedule(f, rat2(-shift), rat2(shift+1), residual, fixed.R(1, 100000000))
				if err != nil {
					t.Fatal(err)
				}
				t.Logf("owners=%d change-band=%d scheduled-steps=%d", owners, band, schedule.Steps)
				p := testPlan(owners)
				p.Prime = new(big.Int).Sub(pow2(521), big.NewInt(1)).String()
				p.MemoryBytes = 64 << 20
				p.Wires = []Wire{
					{Name: "old", Op: "input", Owner: p.Owners[0], Fraction: f, Minimum: pow2(f).String(), Bound: pow2(f + 1).String()},
					{Name: "new", Op: "input", Owner: p.Owners[owners-1], Fraction: f, Minimum: pow2(uint(f - shift)).String(), Bound: pow2(uint(f + shift + 1)).String()},
					{Name: "cold", Op: "goldschmidt", Inputs: []string{"old"}, Fraction: f, Bound: pow2(f + 2).String(), Power: 1, Steps: 4, ErrorBound: "1/100000000"},
					{Name: "warm", Op: "newton", Inputs: []string{"new", "cold"}, Fraction: f, Bound: pow2(uint(f + shift + 1)).String(), Steps: schedule.Steps, ErrorBound: "1/100000000"},
				}
				p.Releases = []string{"warm"}
				old := new(big.Int).Mul(big.NewInt(13), pow2(f-3))
				current := new(big.Int).Set(old)
				if direction > 0 {
					current.Lsh(current, uint(band))
				} else {
					current.Rsh(current, uint(band))
				}
				got := numericFixture(t, p, func(i int, s *Session) ([][]byte, error) {
					if e := s.Begin("changed-denominator"); e != nil {
						return nil, e
					}
					var a, b []*big.Int
					if i == 0 {
						a = []*big.Int{old}
					}
					if i == owners-1 {
						b = []*big.Int{current}
					}
					x, e := s.Input(p.Owners[0], "old", a)
					if e != nil {
						return nil, e
					}
					y, e := s.Input(p.Owners[owners-1], "new", b)
					if e != nil {
						return nil, e
					}
					seed, e := s.Goldschmidt("cold", x[0])
					if e != nil {
						return nil, e
					}
					if _, e = s.Newton("warm", y[0], seed); e != nil {
						return nil, e
					}
					if e = s.Check("changed-denominator"); e != nil {
						return nil, e
					}
					return s.Release(p.Releases)
				})
				field, _ := NewField(p.Prime)
				sum := new(big.Int)
				for _, v := range got[0] {
					sum = field.add(sum, v)
				}
				sum, _ = field.Signed(sum)
				error := new(big.Rat).Abs(new(big.Rat).Sub(new(big.Rat).SetFrac(sum, pow2(f)), new(big.Rat).SetFrac(pow2(f), current)))
				if error.Cmp(new(big.Rat).SetFrac64(1, 100000000)) > 0 {
					t.Fatal("changed-denominator reciprocal escaped certificate", owners, band, direction)
				}
			}
		}
	}
}
