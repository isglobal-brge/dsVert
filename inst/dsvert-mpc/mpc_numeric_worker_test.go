package main

import (
	"fmt"
	"math/big"
	"os"
	"strconv"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/mpc"
)

func fixturePower(n uint) *big.Int { return new(big.Int).Lsh(big.NewInt(1), n) }
func fixtureChange() int {
	value := os.Getenv("DSVERT_P5_CHANGE")
	if value == "" {
		return 0
	}
	n, err := strconv.Atoi(value)
	if err != nil || (n != 0 && n != 1 && n != -1 && n != 4 && n != -4) {
		panic("invalid fixture change band")
	}
	return n
}
func fixtureFraction() uint {
	if fixtureChange() != 0 {
		return 64
	}
	return 40
}
func fixturePrime() string {
	if fixtureChange() != 0 {
		return new(big.Int).Sub(fixturePower(521), big.NewInt(1)).String()
	}
	return mpcTestPrime
}
func fixtureWarmBand() (uint, uint) {
	change := fixtureChange()
	if change == 0 {
		return 0, 1
	}
	shift := uint(2)
	if change == 4 || change == -4 {
		shift = 6
	}
	lo := new(big.Rat).SetFrac(big.NewInt(1), fixturePower(shift))
	hi := new(big.Rat).SetInt(fixturePower(shift + 1))
	_, residual, err := fixed.NewtonSeed(64, lo, hi, new(big.Rat).Sub(fixed.R(1, 2), fixed.R(1, 100000000)), new(big.Rat).Add(fixed.R(1, 1), fixed.R(1, 100000000)))
	if err != nil {
		panic(err)
	}
	schedule, err := fixed.NewtonSchedule(64, lo, hi, residual, fixed.R(1, 100000000))
	if err != nil {
		panic(err)
	}
	return shift, schedule.Steps
}
func fixtureNumericPlan(p *mpc.Plan, kind string, n int) {
	f := fixtureFraction()
	shift, warmSteps := fixtureWarmBand()
	x := mpc.Wire{Name: "x", Op: "input", Owner: p.Owners[0], Fraction: f, Bound: new(big.Int).Sub(fixturePower(f+2), big.NewInt(1)).String()}
	if kind == "truncpr" {
		x.Fraction = 2 * f
		x.Bound = new(big.Int).Sub(fixturePower(2*f+2), big.NewInt(1)).String()
	}
	if kind == "cold" || kind == "warm" {
		x.Minimum = fixturePower(f).String()
		x.Bound = fixturePower(f + 1).String()
	}
	p.Wires = []mpc.Wire{x}
	if fixtureChange() != 0 {
		if kind != "warm" {
			panic("changed denominator fixture requires warm reciprocal")
		}
		p.Wires = append(p.Wires, mpc.Wire{Name: "y", Op: "input", Owner: p.Owners[len(p.Owners)-1], Fraction: f, Minimum: fixturePower(f - shift).String(), Bound: fixturePower(f + shift + 1).String()})
	}
	p.Releases = nil
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("result%d", i)
		w := mpc.Wire{Name: name, Inputs: []string{"x"}, Fraction: f, Bound: fixturePower(f + 2).String()}
		switch kind {
		case "truncpr":
			w.Op = "truncpr"
			w.IntegerBits = 2*f + 3
			w.Drop = f
		case "compare":
			w.Op = "ltz"
			w.IntegerBits = f + 3
			w.Fraction = 0
			w.Bound = "1"
		case "cold", "warm":
			w.Op = "goldschmidt"
			w.Steps = 4
			w.Power = 1
			w.ErrorBound = "1/100000000"
			if kind == "warm" {
				w.Name = fmt.Sprintf("cold%d", i)
				p.Wires = append(p.Wires, w)
				w.Inputs = []string{"x", w.Name}
				w.Name = name
				w.Op = "newton"
				w.Steps = warmSteps
				if fixtureChange() != 0 {
					w.Inputs[0] = "y"
					w.Bound = fixturePower(f + shift + 1).String()
				}
			}
		default:
			panic("unknown synthetic numerical fixture")
		}
		p.Wires = append(p.Wires, w)
		p.Releases = append(p.Releases, name)
	}
}
func fixtureNumericMaterial(desk *mpcDealer, local map[string]map[string]fixtureMaterial, kind string, n int) {
	_, warmSteps := fixtureWarmBand()
	put := func(id string, values []*big.Int) {
		for _, v := range values {
			for owner, share := range desk.share(v) {
				item := local[owner][id]
				item.Values = append(item.Values, fixtureElement{share.X.String(), share.MAC.String()})
				local[owner][id] = item
			}
		}
	}
	bits := func(id string, width uint) {
		if fixtureChange() != 0 {
			width = 4*fixtureFraction() + 96
		}
		values := make([]*big.Int, width)
		for i := range values {
			values[i] = new(big.Int).SetUint64(uint64(desk.random().Bit(0)))
		}
		put("integer-mask/"+id, values)
	}
	triple := func(label string, i int) {
		a, b := desk.random(), desk.random()
		put(fmt.Sprintf("numeric/%s/%d", label, i), []*big.Int{a, b, desk.mod(new(big.Int).Mul(a, b))})
	}
	cold := func(name string) {
		bits(name+"/normalize", 107)
		bits(name+"/denormalize", 112)
		triple(name+"/initial", 0)
		for step := 0; step < 4; step++ {
			label := fmt.Sprintf("%s/step/%d", name, step)
			triple(label, 0)
			bits(label+"/y", 192)
			if step < 3 {
				triple(label, 1)
				bits(label+"/x", 232)
			}
		}
	}
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("result%d", i)
		switch kind {
		case "truncpr":
			bits(name, 147)
		case "compare":
			bits(name, 107)
			for width, level := 42, 0; width > 1; width, level = (width+1)/2, level+1 {
				for j := 0; j < 2*(width/2); j++ {
					triple(fmt.Sprintf("%s/carry/%d", name, level), j)
				}
			}
		case "cold":
			cold(name)
		case "warm":
			cold(fmt.Sprintf("cold%d", i))
			bits(name+"/damp", 108)
			for step := uint(0); step < warmSteps; step++ {
				label := fmt.Sprintf("%s/step/%d", name, step)
				for _, part := range []string{"dy", "y"} {
					triple(label+"/"+part, 0)
					bits(label+"/"+part, 232)
				}
			}
		}
	}
}
func fixtureNumericRun(s *mpc.Session, p mpc.Plan, kind string, n int, owner string, costs map[string]fixtureCost) ([][]byte, error) {
	if e := s.Begin("numeric-online"); e != nil {
		return nil, e
	}
	f := p.Wires[0].Fraction
	x := new(big.Int).Mul(big.NewInt(-13), fixturePower(f-3))
	if kind == "cold" || kind == "warm" {
		x.Neg(x)
	}
	var clear []*big.Int
	if owner == p.Owners[0] {
		clear = []*big.Int{x}
	}
	a, e := s.Input(p.Owners[0], "x", clear)
	if e != nil {
		return nil, e
	}
	denominator := a[0]
	if change := fixtureChange(); change != 0 {
		current := new(big.Int).Set(x)
		if change > 0 {
			current.Lsh(current, uint(change))
		} else {
			current.Rsh(current, uint(-change))
		}
		clear = nil
		last := p.Owners[len(p.Owners)-1]
		if owner == last {
			clear = []*big.Int{current}
		}
		input, err := s.Input(last, "y", clear)
		if err != nil {
			return nil, err
		}
		denominator = input[0]
	}
	for i, name := range p.Releases {
		measure := func(stage string, call func() error) error {
			defer fixtureTiming(costs, stage, 1)()
			return call()
		}
		switch kind {
		case "truncpr":
			_, e = s.TruncPr(name, a[0])
		case "compare":
			_, e = s.LTZ(name, a[0])
		case "cold":
			e = measure("operation-cold", func() error { _, err := s.Goldschmidt(name, a[0]); return err })
		case "warm":
			var seed mpc.Share
			e = measure("operation-cold", func() error { var err error; seed, err = s.Goldschmidt(fmt.Sprintf("cold%d", i), a[0]); return err })
			if e == nil {
				e = measure("operation-warm", func() error { _, err := s.Newton(name, denominator, seed); return err })
			}
		}
		if e != nil {
			return nil, e
		}
	}
	defer fixtureTiming(costs, "release-barrier", 1)()
	if e = s.Check("numeric-online"); e != nil {
		return nil, e
	}
	return s.Release(p.Releases)
}
