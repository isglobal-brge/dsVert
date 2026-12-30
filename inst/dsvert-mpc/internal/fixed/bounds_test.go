package fixed

import (
	"errors"
	"math/big"
	"testing"
)

func TestComposedEnclosures(t *testing.T) {
	for _, af := range []uint{0, 8, 40} {
		for _, bf := range []uint{0, 8, 40} {
			a, _ := New(R(-13, 8), R(7, 4), ULP(af), af)
			b, _ := New(R(-3, 2), R(11, 8), ULP(bf), bf)
			p := Multiply(a, b)
			z, err := Rescale(p, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, x := range []*big.Rat{a.lo, a.hi, R(0, 1)} {
				for _, y := range []*big.Rat{b.lo, b.hi, R(0, 1)} {
					for _, sign := range []int64{-1, 1} {
						actual := mul(add(x, mul(R(sign, 1), a.error)), add(y, mul(R(-sign, 1), b.error)))
						if abs(sub(actual, mul(x, y))).Cmp(p.error) > 0 {
							t.Fatal("product enclosure")
						}
					}
				}
			}
			want := p.Error()
			if p.Fraction() > 0 {
				want = add(want, R(1, 1))
			}
			if z.error.Cmp(want) != 0 {
				t.Fatal("worst-case ulp not charged")
			}
			lo, _ := a.Range()
			lo.SetInt64(999)
			if a.lo.Cmp(R(-13, 8)) != 0 {
				t.Fatal("mutable range escaped")
			}
		}
	}
}

func rounded(x *big.Int, drop uint, up bool) *big.Int {
	d := new(big.Int).Lsh(big.NewInt(1), drop)
	q, r := new(big.Int).DivMod(x, d, new(big.Int))
	if up && r.Sign() != 0 {
		q.Add(q, big.NewInt(1))
	}
	return q
}
func TestGoldschmidtExactRoundingEnclosure(t *testing.T) {
	for _, f := range []uint{16, 40, 64} {
		for steps := uint(1); steps <= 6; steps++ {
			profile, e := Goldschmidt(f, steps, R(0, 1))
			if e != nil {
				t.Fatal(e)
			}
			scale := new(big.Int).Lsh(big.NewInt(1), f)
			scale2 := new(big.Int).Mul(scale, scale)
			A := rounded(new(big.Int).Mul(big.NewInt(14571), scale), 0, false)
			A.Add(A, big.NewInt(2500)).Quo(A, big.NewInt(5000))
			for _, numerator := range []int64{8, 9, 13, 15, 16} {
				for _, up := range []bool{false, true} {
					b := new(big.Int).Rsh(new(big.Int).Mul(scale, big.NewInt(numerator)), 4)
					w := new(big.Int).Sub(A, new(big.Int).Mul(big.NewInt(2), b))
					x := new(big.Int).Sub(scale2, new(big.Int).Mul(b, w))
					y := new(big.Int).Set(w)
					for i := uint(0); i < steps; i++ {
						y = rounded(new(big.Int).Mul(y, new(big.Int).Add(scale2, x)), 2*f, up)
						if i+1 < steps {
							x = rounded(new(big.Int).Mul(x, x), 2*f, up)
						}
					}
					err := abs(sub(new(big.Rat).SetFrac(y, scale), new(big.Rat).SetFrac(scale, b)))
					if err.Cmp(profile.Error) > 0 {
						t.Fatal("Goldschmidt error outside enclosure", f, steps, numerator, up, err, profile.Error)
					}
				}
			}
		}
	}
}
func TestNewtonScheduleAndRounding(t *testing.T) {
	for _, f := range []uint{40, 64} {
		for _, residual := range []*big.Rat{R(1, 100), R(1, 2), R(9999, 10000)} {
			p, e := NewtonSchedule(f, R(1, 1), R(2, 1), residual, R(1, 100000000))
			if e != nil {
				t.Fatal(e)
			}
			if p.Steps == 0 || p.Error.Cmp(R(1, 100000000)) > 0 {
				t.Fatal("schedule lacks certificate")
			}
		}
		scale := new(big.Int).Lsh(big.NewInt(1), f)
		d := new(big.Int).Rsh(new(big.Int).Mul(scale, big.NewInt(13)), 3)
		for _, up := range []bool{false, true} {
			y := new(big.Int).Rsh(new(big.Int).Set(scale), 1)
			p, e := Newton(f, 6, R(1, 1), R(2, 1), R(3, 16))
			if e != nil {
				t.Fatal(e)
			}
			for i := 0; i < 6; i++ {
				dy := rounded(new(big.Int).Mul(d, y), f, up)
				y = rounded(new(big.Int).Mul(y, new(big.Int).Sub(new(big.Int).Mul(big.NewInt(2), scale), dy)), f, up)
			}
			if abs(sub(new(big.Rat).SetFrac(y, scale), R(8, 13))).Cmp(p.Error) > 0 {
				t.Fatal("Newton error outside enclosure")
			}
		}
	}
}
func TestAdaptiveFieldAndPrecision(t *testing.T) {
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(189))
	large := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 521), big.NewInt(1))
	build := func(f uint) ([]Bound, []Bound, uint64, error) {
		a, _ := New(R(-2, 1), R(2, 1), ULP(f), f)
		b := Multiply(a, a)
		c, _ := Rescale(b, f)
		return []Bound{a, b, c}, []Bound{c}, 1, nil
	}
	plan, e := Adapt(16, 8, []*big.Int{p, large}, ULP(120), build)
	if e != nil || plan.Fraction <= 120 || plan.Prime.Cmp(large) != 0 {
		t.Fatal("adaptive precision/field", plan.Fraction, e)
	}
	if _, e = Adapt(16, 8, []*big.Int{p}, ULP(120), build); e == nil {
		t.Fatal("unfitting graph accepted")
	}
	_, err, e := Binary64Error(R(1, 3))
	if e != nil || err.Sign() == 0 {
		t.Fatal("binary64 conversion uncharged")
	}
}

func TestAdaptiveReciprocalWidePublicBand(t *testing.T) {
	prime := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(189))
	large := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 521), big.NewInt(1))
	build := func(f uint) ([]Bound, []Bound, uint64, error) {
		profile, e := GoldschmidtSchedule(f, R(1, 65536), R(1, 1), ULP(f), R(1, 10000000))
		if e != nil {
			return nil, nil, 0, e
		}
		y, _ := New(R(0, 1), mul(profile.MaxY, add(R(1, 1), profile.MaxX)), R(0, 1), 3*f)
		x, _ := New(R(0, 1), mul(profile.MaxX, profile.MaxX), R(0, 1), 4*f)
		result, _ := New(R(1, 256), R(256, 1), add(div(profile.Error, R(256, 1)), ULP(f)), f)
		return []Bound{x, y, result}, []Bound{result}, profile.Products, nil
	}
	plan, e := Adapt(40, 8, []*big.Int{prime, large}, R(1, 100000000), build)
	if e != nil || plan.Fraction <= 40 || plan.Prime.Cmp(large) != 0 || plan.Work < 20 {
		t.Fatal("wide-band adaptive reciprocal", plan, e)
	}
}

func TestAdaptiveNewtonRaisesPrecisionBeforeContraction(t *testing.T) {
	prime := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(189))
	if _, err := NewtonSchedule(1, R(1, 1), R(2, 1), R(1, 2), ULP(30)); !errors.Is(err, ErrPrecision) {
		t.Fatal("low precision did not request refinement", err)
	}
	build := func(f uint) ([]Bound, []Bound, uint64, error) {
		profile, err := NewtonSchedule(f, R(1, 1), R(2, 1), R(1, 2), ULP(30))
		if err != nil {
			return nil, nil, 0, err
		}
		product, _ := New(R(0, 1), mul(R(3, 1), profile.MaxY), R(0, 1), 2*f)
		output, _ := New(R(1, 2), R(1, 1), profile.Error, f)
		return []Bound{product}, []Bound{output}, profile.Products, nil
	}
	plan, err := Adapt(1, 8, []*big.Int{prime}, ULP(30), build)
	if err != nil || plan.Fraction <= 30 || plan.Outputs[0].Error().Cmp(ULP(30)) > 0 {
		t.Fatal("Newton precision was not adapted", plan.Fraction, err)
	}
}

func TestAdaptiveOutputCapacityAndPrecisionExhaustion(t *testing.T) {
	prime := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(189))
	large := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 521), big.NewInt(1))
	build := func(f uint) ([]Bound, []Bound, uint64, error) {
		intermediate, _ := New(R(0, 1), R(1, 1), R(0, 1), f)
		output, _ := New(R(0, 1), new(big.Rat).SetInt(new(big.Int).Lsh(big.NewInt(1), 250)), R(0, 1), f)
		return []Bound{intermediate}, []Bound{output}, 1, nil
	}
	plan, err := Adapt(1, 8, []*big.Int{prime, large}, ULP(30), build)
	if err != nil || plan.Prime.Cmp(large) != 0 {
		t.Fatal("output was omitted from field sizing", err)
	}
	calls := 0
	_, err = Adapt(2, ^uint(0), []*big.Int{prime}, ULP(30), func(uint) ([]Bound, []Bound, uint64, error) {
		calls++
		return nil, nil, 0, ErrPrecision
	})
	if err == nil || calls != 1 {
		t.Fatal("precision step wrapped instead of exhausting capacity", calls, err)
	}
}
