//go:build dsvert_p5_test

package cross

import (
	"fmt"
	"github.com/markkurossi/mpc/circuit"
	"github.com/markkurossi/mpc/types"
	"math/big"
	"testing"
)

// Decode a shared field sum once, then retain one shared highest-set-bit
// indicator per public integer bit. This is the same normalization as the
// threshold circuits; no bit or scale is opened.
func coxBucketCircuit(P *big.Int, n, skip, length int) *circuit.Circuit {
	width := P.BitLen() + 1
	per := 2 * width * n
	b := coxBuilder{c: circuit.Circuit{NumWires: 2 * per}}
	for o := 0; o < 2; o++ {
		b.c.Inputs = append(b.c.Inputs, circuit.IOArg{Name: fmt.Sprint(o), Type: types.Info{Type: types.TUint, Bits: types.Size(per)}})
	}
	b.zero = b.xor(0, 0)
	b.one = b.gate(circuit.XNOR, 0, 0)
	outputs := make([]circuit.Wire, n*length)
	for i := 0; i < n; i++ {
		value := b.fieldAdd(coxWires(2*i*width, width), coxWires(per+2*i*width, width), P)
		seen := b.zero
		for k := length - 1; k >= 0; k-- {
			bucket := b.and(value[skip+k], b.not(seen))
			outputs[k*n+i] = bucket
			seen = b.xor(seen, bucket)
		}
	}
	for _, v := range outputs {
		b.xor(v, b.zero)
	}
	b.c.NumGates = len(b.c.Gates)
	b.c.Outputs = circuit.IO{{Name: "shared", Type: types.Info{Type: types.TUint, Bits: types.Size(len(outputs))}}}
	return &b.c
}
func coxRiskBuckets(t *testing.T, r *coxRouter, rounded ScaleValue, length int) []ScaleValue {
	return coxRiskBucketValues(t, r, rounded, length, true)
}
func coxRiskBucketValues(t *testing.T, r *coxRouter, rounded ScaleValue, length int, scaled bool) []ScaleValue {
	f := r.f
	n := rounded.Len()
	width := f.he.P.BitLen() + 1
	skip := int(f.Plan.Fraction)
	bits := make([][]byte, f.Plan.Owners)
	for o := range bits {
		bits[o] = make([]byte, n*length)
	}
	chunk := 1024
	if f.Plan.Owners == 2 {
		chunk = 32
	}
	for start := 0; start < n; start += chunk {
		end := min(n, start+chunk)
		count := end - start
		var shares [][]byte
		if f.Plan.Owners == 2 {
			var input [2][]bool
			for o := range input {
				for i := start; i < end; i++ {
					for copy := 0; copy < 2; copy++ {
						for bit := 0; bit < width; bit++ {
							input[o] = append(input[o], rounded.shares[o][i].Bit(bit) != 0)
						}
					}
				}
			}
			shares = coxYao(t, r, coxBucketCircuit(f.he.P, count, skip, length), input)
		} else {
			index := make([]int, count)
			for i := range index {
				index[i] = start + i
			}
			g := coxNewGMW(t)
			input := coxInputX(f.Gather(t, rounded, index).shares, width, f.he.P)
			value := g.fieldAdd(g.fieldAdd(input[0], input[1], f.he.P), input[2], f.he.P)
			seen := coxZerosX(count)
			shares = make([][]byte, 3)
			for o := range shares {
				shares[o] = make([]byte, count*length)
			}
			for k := length - 1; k >= 0; k-- {
				bucket := g.and(value[skip+k], coxNotX(seen))
				seen = coxXorX(seen, bucket)
				for o := range shares {
					copy(shares[o][k*count:], bucket.share[o])
				}
			}
			f.he.Cost.Bytes += g.bytes
			f.he.Cost.Rounds += g.messages
		}
		for o := range bits {
			for k := 0; k < length; k++ {
				copy(bits[o][k*n+start:k*n+end], shares[o][k*count:(k+1)*count])
			}
		}
	}
	values := coxArithmeticBits(t, r, bits, scaled)
	result := make([]ScaleValue, length)
	index := make([]int, n)
	for k := range result {
		for i := range index {
			index[i] = k*n + i
		}
		result[k] = f.Gather(t, values, index)
	}
	return result
}
func TestCoxRiskBuckets(t *testing.T) {
	for _, owners := range []int{2, 3} {
		t.Run(fmt.Sprint(owners), func(t *testing.T) {
			f := NewScaleFixture(t, ScalePlan{owners, 32, 32, 100000})
			r := &coxRouter{f: f}
			values, weights := make([]*big.Rat, 8), make([]*big.Rat, 8)
			for i := range values {
				values[i] = scaleRat(int64(i + 1))
				weights[i] = scaleRat(1 << i)
			}
			a := f.Input(t, values, owners-1, scaleRat(1), scaleRat(8))
			a = f.Add(t, a, f.Constant(t, big.NewRat(1, 2), 8))
			for k, bucket := range coxRiskBuckets(t, r, a, 4) {
				scaleAssert(t, f.Total(t, f.PublicProduct(t, bucket, weights)), scaleRat([]int64{1, 6, 120, 128}[k]))
			}
			if r.comparisons != 0 || r.decisions != 0 {
				t.Fatal("normalization opened a predicate")
			}
		})
	}
}

func TestCoxRiskScale(t *testing.T) {
	for _, owners := range []int{2, 3} {
		t.Run(fmt.Sprint(owners), func(t *testing.T) {
			f := NewScaleFixture(t, ScalePlan{owners, 32, 32, 100000})
			r := &coxRouter{f: f}
			values, weights := make([]*big.Rat, 8), make([]*big.Rat, 8)
			for i := range values {
				values[i] = scaleRat(int64(i + 1))
				weights[i] = scaleRat(1 << i)
			}
			a := f.Input(t, values, owners-1, scaleRat(1), scaleRat(8))
			inverse, logs := coxRiskScale(t, r, a, f.Constant(t, scaleRat(0), 8), 8)
			scaleAssert(t, f.Total(t, f.PublicProduct(t, inverse, weights)), scaleRat(50))
			ln2, _ := coxLocalLog(scaleRat(2), 96)
			scaleAssert(t, f.Total(t, f.PublicProduct(t, logs, weights)), srmul(scaleRat(630), ln2))
			if r.comparisons != 0 || r.decisions != 0 {
				t.Fatal("normalization opened a predicate")
			}
		})
	}
}
