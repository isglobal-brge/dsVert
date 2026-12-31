//go:build dsvert_p5_test

package cross

import (
	"bytes"
	"encoding/json"
	"math/big"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestScaleBudget(t *testing.T) {
	for _, tc := range []struct {
		p    ScalePlan
		want uint
	}{{ScalePlan{2, 48, 30, 100000000}, 194}, {ScalePlan{3, 48, 30, 100000000}, 192}} {
		got, e := tc.p.RequiredBits()
		if e != nil || got != tc.want {
			t.Fatal(got, e)
		}
	}
	for _, p := range []ScalePlan{{}, {1, 48, 30, 1}, {4, 48, 30, 1}, {2, 48, 30, 0}} {
		if _, e := p.RequiredBits(); e == nil {
			t.Fatal("invalid plan accepted")
		}
	}
}
func scaleAssert(t *testing.T, v ScaleTotal, want *big.Rat) {
	t.Helper()
	if new(big.Rat).Abs(new(big.Rat).Sub(v.Value, want)).Cmp(v.Error) > 0 {
		t.Fatalf("total escaped certificate: got %s want %s error %s", v.Value, want, v.Error)
	}
}
func TestScaleProducts(t *testing.T) {
	for _, owners := range []int{2, 3} {
		t.Run(big.NewInt(int64(owners)).String(), func(t *testing.T) {
			f := NewScaleFixture(t, ScalePlan{owners, 48, 30, 100000})
			a := []*big.Rat{big.NewRat(-3, 7), big.NewRat(5, 9), scaleRat(0), scaleRat(1)}
			b := []*big.Rat{scaleRat(2), big.NewRat(-7, 8), scaleRat(1), big.NewRat(3, 5)}
			x := f.Input(t, a, 0, scaleRat(-1), scaleRat(1))
			y := f.Input(t, b, owners-1, scaleRat(-1), scaleRat(2))
			product := f.Mul(t, x, y)
			want := new(big.Rat)
			for i := range a {
				want.Add(want, new(big.Rat).Mul(a[i], b[i]))
			}
			scaleAssert(t, f.Total(t, product), want)
			scaleAssert(t, f.TotalProduct(t, x, y), want)
			scaleAssert(t, f.TotalTimesOwner(t, x, b, owners-1, scaleRat(-1), scaleRat(2)), want)
			scaleAssert(t, f.Total(t, f.TimesOwner(t, x, b, owners-1, scaleRat(-1), scaleRat(2))), want)
			if _, e := json.Marshal(product); e == nil {
				t.Fatal("slots serialized")
			}
			groups := f.Group(t, product, []int{0, 1, 0, 1}, 2)
			scaleAssert(t, f.Total(t, groups), want)
			if f.Plan.Owners == 3 && f.he.Cost.Rounds < 5 {
				t.Fatal("missing J3 traffic")
			}
		})
	}
}
func TestScalePublicFactors(t *testing.T) {
	for _, owners := range []int{2, 3} {
		f := NewScaleFixture(t, ScalePlan{owners, 48, 30, 1000})
		one := f.Constant(t, scaleRat(1), 3)
		for _, c := range []*big.Rat{scaleRat(0), scaleRat(-2), big.NewRat(3, 7)} {
			scaleAssert(t, f.Total(t, f.Scale(t, one, c)), new(big.Rat).Mul(scaleRat(3), c))
		}
		scaleAssert(t, f.Total(t, f.PublicProduct(t, one, []*big.Rat{scaleRat(0), big.NewRat(1, 2), scaleRat(-1)})), big.NewRat(-1, 2))
	}
}

func TestScaleUploadReuse(t *testing.T) {
	for _, owners := range []int{2, 3} {
		f := NewScaleFixture(t, ScalePlan{owners, 48, 30, 1000})
		x := f.Input(t, []*big.Rat{big.NewRat(-1, 4), big.NewRat(3, 4)}, 0, scaleRat(-1), scaleRat(1))
		v := []*big.Rat{scaleRat(1), scaleRat(-1)}
		scaleAssert(t, f.TotalTimesOwner(t, x, v, owners-1, scaleRat(-1), scaleRat(1)), scaleRat(-1))
		u, r, masks := f.he.Cost.Uploads, f.he.Cost.Returns, f.he.Cost.Masks
		scaleAssert(t, f.TotalTimesOwner(t, x, v, owners-1, scaleRat(-1), scaleRat(1)), scaleRat(-1))
		if f.he.Cost.Uploads != u || f.he.Cost.Returns <= r || f.he.Cost.Masks <= masks || f.cacheHits == 0 {
			t.Fatal("reuse must save uploads and retain fresh returns")
		}
	}
}

func TestScaleNewton(t *testing.T) {
	for _, owners := range []int{2, 3} {
		f := NewScaleFixture(t, ScalePlan{owners, 64, 30, 100000})
		x := []*big.Rat{scaleRat(1), scaleRat(7), scaleRat(445)}
		d := f.Input(t, x, owners-1, scaleRat(1), scaleRat(446))
		w, steps := f.Reciprocal(t, d, scaleRat(1), scaleRat(446), big.NewRat(1, 1000000000000))
		want := new(big.Rat)
		for _, v := range x {
			want.Add(want, new(big.Rat).Inv(v))
		}
		scaleAssert(t, f.Total(t, w), want)
		if steps < 10 || steps > 20 {
			t.Fatal("public Newton schedule", steps)
		}
	}
}

func TestScalePriceFile(t *testing.T) {
	if os.Getenv("DSVERT_SCALE_PRICE_OUTPUT") == "" {
		t.Skip("explicit price request only")
	}
	results := []map[string]any{}
	for _, owners := range []int{2, 3} {
		for _, n := range []int{1000, 10000, 100000} {
			started := time.Now()
			f := NewScaleFixture(t, ScalePlan{owners, 48, 30, uint64(n)})
			setup := f.he.Cost.Bytes
			a, b := make([]*big.Rat, n), make([]*big.Rat, n)
			want := new(big.Rat)
			for i := range a {
				a[i] = big.NewRat(int64(i%11-5), 8)
				b[i] = big.NewRat(int64(i%7-3), 4)
				want.Add(want, new(big.Rat).Mul(a[i], b[i]))
			}
			x := f.Input(t, a, 0, scaleRat(-1), scaleRat(1))
			y := f.Input(t, b, owners-1, scaleRat(-1), scaleRat(1))
			entry := f.he.Cost.Bytes - setup
			before := f.he.Cost.Bytes
			product := f.Mul(t, x, y)
			body := f.he.Cost.Bytes - before
			scaleAssert(t, f.Total(t, product), want)
			results = append(results, map[string]any{"owners": owners, "n": n, "scope": "one S2 product and S3 cut, not a model fit", "setup_bytes": setup, "entry_bytes": entry, "product_bytes": body, "seconds": time.Since(started).Seconds(), "measurement": f.Measurement()})
		}
	}
	raw, e := json.MarshalIndent(results, "", "  ")
	fixtureRequire(t, e)
	fixtureRequire(t, os.WriteFile(os.Getenv("DSVERT_SCALE_PRICE_OUTPUT"), raw, 0600))
}

// Named admission/domain refusal fixtures only. No altered cryptographic
// messages or exploitation code are part of this harness.
func TestScaleRefusals(t *testing.T) {
	for _, name := range []string{"owner-box", "truncation-budget", "product-magnitude", "duplicate-visit"} {
		command := exec.Command(os.Args[0], "-test.run=^TestScaleRefusalChild$")
		command.Env = append(os.Environ(), "DSVERT_SCALE_REFUSAL="+name)
		raw, e := command.CombinedOutput()
		if e == nil || !bytes.Contains(raw, []byte("FAIL")) {
			t.Fatalf("named refusal %s was not enforced", name)
		}
	}
}
func TestScaleRefusalChild(t *testing.T) {
	name := os.Getenv("DSVERT_SCALE_REFUSAL")
	if name == "" {
		t.Skip("named refusal subprocess")
	}
	plan := ScalePlan{2, 48, 30, 100}
	if name == "truncation-budget" {
		plan.Truncations = 1
	}
	if name == "product-magnitude" {
		plan.Magnitude = 1
	}
	f := NewScaleFixture(t, plan)
	switch name {
	case "owner-box":
		f.Input(t, []*big.Rat{scaleRat(2)}, 0, scaleRat(0), scaleRat(1))
	case "truncation-budget":
		a := f.Constant(t, scaleRat(1), 2)
		f.Mul(t, a, a)
	case "product-magnitude":
		a := f.Constant(t, scaleRat(2), 2)
		f.Mul(t, a, a)
	case "duplicate-visit":
		scaleGEE(t, f, scaleData{Owners: 2, Box: 1, Family: "gaussian", Correlation: "independence", X: [][]float64{{1}, {1}}, Y: []float64{0, 1}, Beta: []float64{0}, ColumnOwners: []int{0}, Cluster: []int{0, 0}, Wave: []int{0, 0}})
	default:
		t.Fatal("unknown named refusal")
	}
}
