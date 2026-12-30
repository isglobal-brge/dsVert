package mpc

import (
	"fmt"
	"math/big"
	"testing"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

func TestSecretTranscendentalGraphs(t *testing.T) {
	for _, owners := range []int{2, 3} {
		for _, terms := range []uint{0, 48} {
			for _, op := range []string{"exp2", "log2", "exp", "log"} {
				t.Run(fmt.Sprintf("%s/%d/terms%d", op, owners, terms), func(t *testing.T) {
					const f = 64
					p := testPlan(owners)
					p.MemoryBytes = 128 << 20
					p.Exits = nil
					in := Wire{Name: "x", Op: "input", Owner: p.Owners[0], Fraction: f, Bound: new(big.Int).Mul(big.NewInt(4), pow2(f)).String()}
					if op == "log" || op == "log2" {
						in.Minimum = new(big.Int).Rsh(pow2(f), 2).String()
					}
					out := Wire{Name: "y", Op: op, Inputs: []string{"x"}, Fraction: f, Steps: 9, Terms: terms}
					graph, err := transcendentalGraph(in, out, p.MemoryBytes)
					if err != nil {
						t.Fatal(err)
					}
					bound := graph.bound(graph.output)
					if bound.Error().Cmp(fixed.R(1, 100000000)) >= 0 {
						t.Fatal("whole-operation certificate exceeds target", bound.Error().FloatString(20))
					}
					out.Bound, out.ErrorBound = bound.IntegerBound().String(), bound.Error().RatString()
					p.Wires = []Wire{in, out}
					p.Releases = []string{"y"}
					p, err = p.WithSizedField()
					if err != nil {
						t.Fatal(err)
					}
					values := []int64{-4, -1, 0, 1, 4}
					if op == "log" || op == "log2" {
						values = []int64{1, 2, 4, 8, 16}
					}
					for _, v := range values {
						x := new(big.Rat).SetInt64(v)
						if op == "log" || op == "log2" {
							x.Quo(x, big.NewRat(4, 1))
						}
						raw := new(big.Int).Quo(new(big.Int).Mul(x.Num(), pow2(f)), x.Denom())
						got := numericFixture(t, p, func(i int, s *Session) ([][]byte, error) {
							if e := s.Begin("transcendental"); e != nil {
								return nil, e
							}
							var input []*big.Int
							if i == 0 {
								input = []*big.Int{raw}
							}
							a, e := s.Input(p.Owners[0], "x", input)
							if e != nil {
								return nil, e
							}
							if _, e = s.Transcendental("y", a[0]); e != nil {
								return nil, e
							}
							if e = s.Check("transcendental"); e != nil {
								return nil, e
							}
							return s.Release(p.Releases)
						})
						field, _ := NewField(p.Prime)
						sum := new(big.Int)
						for _, part := range got[0] {
							sum = field.add(sum, part)
						}
						sum, _ = field.Signed(sum)
						y := new(big.Rat).Mul(new(big.Rat).SetInt(sum), fixed.ULP(f))
						want, referenceError := transcendentalReference(x, op)
						delta := new(big.Rat).Abs(new(big.Rat).Sub(y, want))
						slack := new(big.Rat).Add(bound.Error(), referenceError)
						if delta.Cmp(slack) > 0 {
							t.Fatalf("%s(%s): %s differs beyond %s", op, x.RatString(), y.FloatString(18), slack.FloatString(18))
						}
					}
				})
			}
		}
	}
}

// Independent rational series and explicit tails enclose the true function.
func transcendentalReference(x *big.Rat, op string) (*big.Rat, *big.Rat) {
	ln2, ln2Error := fixed.LogTwo()
	y := new(big.Rat).Set(x)
	extra := new(big.Rat)
	if op == "exp2" {
		y.Mul(y, ln2)
		extra.Mul(new(big.Rat).Abs(x), ln2Error)
	}
	if op == "exp" || op == "exp2" {
		sum, term := big.NewRat(1, 1), big.NewRat(1, 1)
		for i := 1; i <= 128; i++ {
			term.Mul(term, y)
			term.Quo(term, big.NewRat(int64(i), 1))
			sum.Add(sum, term)
		}
		term.Mul(term, y)
		term.Quo(term, big.NewRat(129, 1))
		term.Abs(term)
		// |y| <= 4 on these fixtures; exp(5) < 3^5 bounds both the
		// Taylor remainder and uncertainty in the base-2 conversion.
		tail := new(big.Rat).Mul(big.NewRat(243, 1), new(big.Rat).Add(term, extra))
		return sum, tail
	}
	z := new(big.Rat).Quo(new(big.Rat).Sub(x, big.NewRat(1, 1)), new(big.Rat).Add(x, big.NewRat(1, 1)))
	z2 := new(big.Rat).Mul(z, z)
	term := new(big.Rat).Set(z)
	sum := new(big.Rat)
	for i := 0; i < 128; i++ {
		sum.Add(sum, new(big.Rat).Quo(term, big.NewRat(int64(2*i+1), 1)))
		term.Mul(term, z2)
	}
	sum.Mul(sum, big.NewRat(2, 1))
	tail := new(big.Rat).Quo(new(big.Rat).Mul(big.NewRat(2, 1), new(big.Rat).Abs(term)), new(big.Rat).Mul(big.NewRat(257, 1), new(big.Rat).Sub(big.NewRat(1, 1), z2)))
	if op == "log2" {
		lower := new(big.Rat).Sub(ln2, ln2Error)
		extra.Quo(new(big.Rat).Mul(new(big.Rat).Abs(sum), ln2Error), new(big.Rat).Mul(lower, lower))
		tail.Quo(tail, lower)
		tail.Add(tail, extra)
		sum.Quo(sum, ln2)
	}
	return sum, tail
}

func TestTranscendentalSchedule(t *testing.T) {
	in := Wire{Name: "x", Op: "input", Owner: "a", Bound: "64", Minimum: "4", Fraction: 4}
	for _, target := range []*big.Rat{fixed.R(1, 100000000), fixed.R(1, 1000000000000)} {
		for _, op := range []string{"log2", "log", "exp2", "exp"} {
			input, output, err := TranscendentalSchedule(in, "y", op, target, 128<<20)
			if err != nil {
				t.Fatal(op, err)
			}
			if input.Fraction <= in.Fraction || output.Steps == 0 {
				t.Fatal("schedule did not adapt")
			}
			graph, err := transcendentalGraph(input, output, 128<<20)
			if err != nil || graph.bound(graph.output).Error().Cmp(target) > 0 {
				t.Fatal("uncertified schedule")
			}
		}
	}
}

func TestTranscendentalInputUncertainty(t *testing.T) {
	epsilon := fixed.R(1, 1000000000000)
	for _, op := range []string{"exp", "exp2", "log", "log2"} {
		lo, hi := fixed.R(-4, 1), fixed.R(4, 1)
		points := []*big.Rat{fixed.R(-1, 1), fixed.R(0, 1), fixed.R(1, 1)}
		if op == "log" || op == "log2" {
			lo = fixed.R(1, 4)
			points = []*big.Rat{lo, fixed.R(1, 1), hi}
		}
		bound, err := transcendentalPerturbation(op, lo, hi, epsilon, 128<<20)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range points {
			center, ce := transcendentalReference(x, op)
			for _, direction := range []int64{-1, 1} {
				near := new(big.Rat).Add(x, new(big.Rat).Mul(epsilon, fixed.R(direction, 1)))
				value, ve := transcendentalReference(near, op)
				delta := new(big.Rat).Abs(new(big.Rat).Sub(center, value))
				if delta.Cmp(new(big.Rat).Add(bound, new(big.Rat).Add(ce, ve))) > 0 {
					t.Fatal("input perturbation escaped", op)
				}
			}
		}
		in := Wire{Name: "x", Op: "input", Owner: "a", Fraction: 4, Bound: "64", Minimum: "4", ErrorBound: epsilon.RatString()}
		input, output, err := TranscendentalSchedule(in, "y", op, fixed.R(1, 100000000), 128<<20)
		if err != nil {
			t.Fatal(err)
		}
		charged, err := declaredInputError(input)
		if err != nil || charged.Cmp(epsilon) <= 0 {
			t.Fatal("owner quantization was omitted")
		}
		graph, err := transcendentalGraph(input, output, 128<<20)
		if err != nil {
			t.Fatal(err)
		}
		input.ErrorBound = ""
		exact, err := transcendentalGraph(input, output, 128<<20)
		if err != nil || graph.bound(graph.output).Error().Cmp(exact.bound(exact.output).Error()) <= 0 {
			t.Fatal("upstream uncertainty was omitted")
		}
	}
	in := Wire{Name: "x", Op: "input", Fraction: 4, Bound: "64", Minimum: "4", ErrorBound: "1/4"}
	if _, _, err := TranscendentalSchedule(in, "y", "log", fixed.R(1, 100000000), 128<<20); err == nil {
		t.Fatal("uncertain nonpositive logarithm accepted")
	}
	in.ErrorBound = "1/100"
	if _, _, err := TranscendentalSchedule(in, "y", "exp", fixed.R(1, 100000000), 128<<20); err == nil {
		t.Fatal("unrefinable upstream error accepted")
	}
}
