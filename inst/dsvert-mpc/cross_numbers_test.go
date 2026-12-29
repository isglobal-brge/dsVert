package main

import (
	"encoding/binary"
	"math"
	"testing"

	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
)

func TestLocalBinaryNumbers(t *testing.T) {
	for _, values := range [][]float64{nil, {1}, {0, math.Copysign(0, -1), math.SmallestNonzeroFloat64, -math.SmallestNonzeroFloat64, 1.2345678901234567, 1e300}} {
		data := make([]byte, 0, 8*len(values))
		for _, v := range values {
			data = binary.LittleEndian.AppendUint64(data, math.Float64bits(v))
		}
		got, err := crossIntegers(data, 40)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(values) {
			t.Fatal("vector shape changed")
		}
		for i, v := range values {
			want, err := xsum.Quantize(v, 40)
			if err != nil {
				t.Fatal(err)
			}
			if got[i].Cmp(want) != 0 {
				t.Fatal("binary64 quantization changed")
			}
		}
	}
}
