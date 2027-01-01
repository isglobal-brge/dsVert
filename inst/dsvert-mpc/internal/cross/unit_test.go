//go:build dsvert_p5_test

package cross

import (
	"bytes"
	"encoding/json"
	"math/big"
	"os"
	"testing"
	"time"
)

// Functional arithmetic only, using synthetic shares already known to this
// test. Check every slot rather than allowing errors to cancel in a total.
func TestUnitFoldedSlots(t *testing.T) {
	for _, owners := range []int{2, 3} {
		f := NewScaleFixture(t, ScalePlan{owners, 138, 81, 1 << 35})
		n := f.he.Profile.Params[0].N()
		x, y := make([]*big.Rat, n+3), make([]*big.Rat, n+3)
		for i := range x {
			x[i] = big.NewRat(int64(i%13-6), 8)
			y[i] = big.NewRat(int64(i%17-8), 16)
		}
		a := f.Input(t, x, 0, scaleRat(-1), scaleRat(1))
		b := f.Input(t, y, owners-1, scaleRat(-1), scaleRat(1))
		before := f.he.Cost
		v := f.Mul(t, a, b)
		if got, want := f.he.Cost.Returns-before.Returns, 2*len(f.he.lanes)*owners*(owners-1)/2; got != want {
			t.Fatalf("folded returns: %d != %d", got, want)
		}
		for i := range x {
			sum := new(big.Int)
			for _, row := range v.shares {
				sum.Add(sum, row[i])
			}
			sum.Mod(sum, f.he.P)
			if sum.Cmp(new(big.Int).Rsh(new(big.Int).Set(f.he.P), 1)) > 0 {
				sum.Sub(sum, f.he.P)
			}
			scaleAssert(t, ScaleTotal{new(big.Rat).SetFrac(sum, scalePow(f.Plan.Fraction)), v.bound.Error()}, srmul(x[i], y[i]))
		}
		t.Logf("owners=%d lanes=%d product_bytes=%d slots=%d", owners, len(f.he.lanes), f.he.Cost.Bytes-before.Bytes, len(x))
	}
}

func TestUnitPriceFile(t *testing.T) {
	path := os.Getenv("DSVERT_UNIT_PRICE_OUTPUT")
	if path == "" {
		t.Skip("explicit synthetic unit price")
	}
	rows := []map[string]any{}
	for _, owners := range []int{2, 3} {
		const n = 100000
		f := NewScaleFixture(t, ScalePlan{owners, 138, 81, 1 << 36})
		x, y := make([]*big.Rat, n), make([]*big.Rat, n)
		want := scaleRat(0)
		for i := range x {
			x[i] = big.NewRat(int64(i%13-6), 8)
			y[i] = big.NewRat(int64(i%17-8), 16)
			want.Add(want, srmul(x[i], y[i]))
		}
		a, b := f.Input(t, x, 0, scaleRat(-1), scaleRat(1)), f.Input(t, y, owners-1, scaleRat(-1), scaleRat(1))
		before := f.he.Cost
		start := time.Now()
		v := f.Mul(t, a, b)
		seconds := time.Since(start).Seconds()
		bytes := f.he.Cost.Bytes - before.Bytes
		scaleAssert(t, f.Total(t, v), want)
		rows = append(rows, map[string]any{"owners": owners, "n": n, "lanes": len(f.he.lanes), "required_bits": f.Measurement()["required_bits"], "product_bytes": bytes, "bytes_per_person": float64(bytes) / n, "product_seconds": seconds, "scope": "S2 product and S3 cut, cold uploads, tile padding included; keys, input sharing and total opening excluded"})
	}
	raw, err := json.MarshalIndent(rows, "", "  ")
	fixtureRequire(t, err)
	fixtureRequire(t, os.WriteFile(path, raw, 0600))
}

func TestUnitPackedTotals(t *testing.T) {
	unitPackedTotals(t, false, false)
}

func TestUnitCompactPacking(t *testing.T) {
	unitPackedTotals(t, true, false)
}

func TestUnitScalarTotalFallback(t *testing.T) {
	unitPackedTotals(t, false, true)
}

func unitPackedTotals(t *testing.T, compact, scalar bool) {
	for _, owners := range []int{2, 3} {
		f := NewScaleFixture(t, ScalePlan{owners, 48, 30, 1000000}, 2, 1)
		f.he.compactPacking = compact
		f.he.scalarTotals = scalar
		n := f.he.Profile.Params[0].N() + 3
		x := make([]*big.Rat, n)
		cols := make([][]*big.Rat, 3)
		bs := make([]ScaleValue, 3)
		want := make([]*big.Rat, 3)
		for i := range x {
			x[i] = big.NewRat(int64(i%13-6), 8)
		}
		a := f.Input(t, x, 0, scaleRat(-1), scaleRat(1))
		for j := range cols {
			cols[j] = make([]*big.Rat, n)
			want[j] = scaleRat(0)
			for i := range x {
				cols[j][i] = big.NewRat(int64((i+j)%7-3), 4)
				want[j].Add(want[j], srmul(x[i], cols[j][i]))
			}
			bs[j] = f.Input(t, cols[j], owners-1, scaleRat(-1), scaleRat(1))
		}
		for j, v := range f.ProductSums(t, a, bs) {
			scaleAssert(t, f.Total(t, v), want[j])
		}
		for j, v := range f.OwnerProducts(t, a, cols, []int{owners - 1, owners - 1, owners - 1}, scaleRat(-1), scaleRat(1), true) {
			scaleAssert(t, f.Total(t, v), want[j])
		}
		if compact {
			count := 0
			var retained uint64
			for _, lane := range f.he.lanes {
				for _, keys := range lane.packing {
					for _, key := range keys {
						if key.wire == nil || key.share.Value != nil {
							t.Fatal("packing key retained an expanded share")
						}
						count++
						retained += uint64(len(key.seed))
						for _, row := range key.wire {
							for _, wire := range row {
								retained += uint64(len(wire))
							}
						}
					}
				}
			}
			if count == 0 {
				t.Fatal("no compact packing keys exercised")
			}
			if retained != unitPackingBytes(f.he.Profile, owners) {
				t.Fatal("public packing-key footprint differs from serialized keys")
			}
			before := f.he.Cost.Bytes
			lane := &f.he.lanes[0]
			eval := f.he.packingEvaluator(t, lane, 0)
			keys := eval.RepackKeys[lane.par.LogN()].(*unitPackingKeySet)
			elements := keys.GetGaloisKeysList()
			first, err := keys.GetGaloisKey(elements[0])
			fixtureRequire(t, err)
			encoded, err := first.MarshalBinary()
			fixtureRequire(t, err)
			_, err = keys.GetGaloisKey(elements[1])
			fixtureRequire(t, err)
			reloaded, err := keys.GetGaloisKey(elements[0])
			fixtureRequire(t, err)
			if reloaded == first {
				t.Fatal("packing key was not evicted")
			}
			decoded, err := reloaded.MarshalBinary()
			fixtureRequire(t, err)
			if !bytes.Equal(encoded, decoded) {
				t.Fatal("packing key changed after eviction")
			}
			if f.he.Cost.Bytes != before {
				t.Fatal("cached packing key was regenerated")
			}
		}
		if scalar {
			for _, lane := range f.he.lanes {
				for _, keys := range lane.packing {
					if len(keys) != 0 {
						t.Fatal("scalar-total fallback generated packing keys")
					}
				}
			}
		}
	}
}

func TestUnitPackingBudget(t *testing.T) {
	for _, c := range [][3]int{{420, 2, 2}, {434, 13, 2}, {367, 2, 2}, {379, 13, 2}, {412, 2, 3}, {356, 2, 3}, {788, 217, 3}} {
		p, err := SharingProfile(new(big.Int).Lsh(big.NewInt(1), uint(c[0])), ChainWork{Terms: c[1], Blocks: 1, MinLanes: 4, Packing: 1})
		fixtureRequire(t, err)
		bytes := unitPackingBytes(p, c[2])
		if (bytes > unitPackingCacheLimit) != (c[0] == 788) {
			t.Fatalf("unexpected public packing budget choice: width=%d owners=%d bytes=%d", c[0], c[2], bytes)
		}
	}
}

// The three-owner multinomial profile has less remaining coefficient error
// budget than the nominal wire width. Exercise slots and packed totals with
// extra retained bits, without relaxing the original correctness allowance.
func TestUnitRoundingMargin(t *testing.T) {
	f := NewScaleFixture(t, ScalePlan{3, 106, 78, 37000000000}, 2, 1)
	needsMore := false
	for _, l := range f.he.lanes {
		q := l.par.RingQ().ModulusAtLevel[l.par.MaxLevel()]
		width := new(big.Int).Mul(new(big.Int).SetUint64(l.par.PlaintextModulus()), big.NewInt(int64(l.par.N()+1)))
		drop := q.BitLen() - (width.Sub(width, big.NewInt(1)).BitLen() + 3)
		if drop > 0 {
			bound := new(big.Int).Mul(l.radius, big.NewInt(7))
			bound.Add(bound, new(big.Int).Lsh(big.NewInt(int64(l.par.N()+1)), uint(drop-1)))
			bound.Mul(bound, new(big.Int).Lsh(new(big.Int).SetUint64(l.par.PlaintextModulus()), 1))
			needsMore = needsMore || bound.Cmp(q) >= 0
		}
	}
	if !needsMore {
		t.Fatal("fixture no longer exercises extra retained bits")
	}
	x := []*big.Rat{big.NewRat(-3, 8), big.NewRat(5, 16), scaleRat(1)}
	y := []*big.Rat{big.NewRat(7, 8), big.NewRat(-1, 4), scaleRat(-1)}
	a := f.Input(t, x, 0, scaleRat(-1), scaleRat(1))
	b := f.Input(t, y, 2, scaleRat(-1), scaleRat(1))
	want := scaleRat(0)
	for i := range x {
		want.Add(want, srmul(x[i], y[i]))
	}
	scaleAssert(t, f.Total(t, f.Mul(t, a, b)), want)
	scaleAssert(t, f.Total(t, f.ProductSums(t, a, []ScaleValue{b})[0]), want)
}

func TestUnitFractionalTotals(t *testing.T) {
	for _, owners := range []int{2, 3} {
		f := NewScaleFixture(t, ScalePlan{owners, 48, 30, 10000})
		a := f.Input(t, []*big.Rat{scaleRat(3)}, 0, scaleRat(3), scaleRat(3))
		b := f.Input(t, []*big.Rat{scaleRat(7)}, owners-1, scaleRat(7), scaleRat(7))
		before := f.he.Cost.Returns
		scaleAssert(t, f.linearTotal(t, []ScaleValue{a, b}, []*big.Rat{big.NewRat(2, 3), big.NewRat(-5, 7)}), scaleRat(-3))
		if f.he.Cost.Returns != before {
			t.Fatal("fractional total issued a protected scalar product")
		}
		d := new(big.Int).Lsh(big.NewInt(1), 300)
		c := new(big.Rat).SetFrac(new(big.Int).Add(d, big.NewInt(1)), d)
		scaleAssert(t, f.linearTotal(t, []ScaleValue{a}, []*big.Rat{c}), srmul(scaleRat(3), c))
		if f.he.Cost.Returns == before {
			t.Fatal("wide numerator did not use bounded fallback")
		}
	}
}

func TestUnitLargeLocalColumns(t *testing.T) {
	n := scaleLocalPoolThreshold + 1
	d := scaleData{Owners: 2, ColumnOwners: []int{0, 1}, Y: make([]float64, n), X: make([][]float64, n)}
	for i := range d.X {
		d.X[i] = []float64{float64(2*(i%2) - 1), float64(i) / float64(2*n)}
	}
	columns := scaleColumns(t, d)
	for j, column := range columns {
		for i, value := range column {
			if value.Cmp(new(big.Rat).SetFloat64(d.X[i][j])) != 0 {
				t.Fatal("local representation changed a design value")
			}
		}
	}
	if columns[0][0] != columns[0][2] {
		t.Fatal("repeated immutable design values were not pooled")
	}
	// The bounded pool must not impose a cardinality limit on a column.
	if columns[1][n-1].Cmp(columns[1][n-2]) <= 0 {
		t.Fatal("continuous values beyond the pool limit changed")
	}
	f := NewScaleFixture(t, ScalePlan{2, 48, 40, 1000000}, (n+8191)/8192, 1)
	a := f.Input(t, columns[0], 0, scaleRat(-1), scaleRat(1))
	for j, total := range f.OwnerProducts(t, a, columns, d.ColumnOwners, scaleRat(-1), scaleRat(1), true) {
		want := scaleRat(0)
		for i, value := range columns[j] {
			want.Add(want, srmul(columns[0][i], value))
		}
		scaleAssert(t, f.Total(t, total), want)
	}
}

func TestUnitOwnerFactorBatches(t *testing.T) {
	for _, owners := range []int{2, 3} {
		f := NewScaleFixture(t, ScalePlan{owners, 48, 30, 1000000}, 2, 1)
		f.factorColumns = 2
		n := f.he.Profile.Params[0].N() + 3
		x := make([]*big.Rat, n)
		for i := range x {
			x[i] = big.NewRat(int64(i%13-6), 8)
		}
		columns := make([][]*big.Rat, 5)
		columnOwners := make([]int, len(columns))
		want := make([]*big.Rat, len(columns))
		for j := range columns {
			columnOwners[j] = owners - 1
			columns[j] = make([]*big.Rat, n)
			want[j] = scaleRat(0)
			for i := range x {
				columns[j][i] = big.NewRat(int64((i+j)%19-9), 16)
				if j == len(columns)-1 {
					columns[j][i] = big.NewRat(int64(i), int64(2*n))
				}
				want[j].Add(want[j], srmul(x[i], columns[j][i]))
			}
		}
		a := f.Input(t, x, 0, scaleRat(-1), scaleRat(1))
		before := f.Cuts
		values := f.OwnerProducts(t, a, columns, columnOwners, scaleRat(-1), scaleRat(1), true)
		if f.Cuts-before != uint64(len(columns)) {
			t.Fatal("factor batches must retain one aggregate cut per output")
		}
		for j, value := range values {
			scaleAssert(t, f.Total(t, value), want[j])
		}
	}
}
