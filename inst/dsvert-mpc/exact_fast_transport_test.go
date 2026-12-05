package main

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"reflect"
	"testing"

	"github.com/markkurossi/mpc/ot"
)

func exactFastLegacyCiphertexts(c0, c1 []ot.Label) string {
	return encodeJSONB64(iknpCiphertextsWire{Zero: iknpEncodeLabels(c0), One: iknpEncodeLabels(c1), Count: len(c0)})
}

func TestExactFastCiphertextFrames(t *testing.T) {
	for _, n := range []int{0, 1, 7, 128, 1000} {
		c0, c1 := make([]ot.Label, n), make([]ot.Label, n)
		for i := range c0 {
			c0[i] = ot.Label{D0: uint64(i), D1: ^uint64(i)}
			c1[i] = ot.Label{D0: uint64(i + 1), D1: ^uint64(i + 5)}
		}
		for _, frame := range []string{iknpEncodeCiphertexts(c0, c1), exactFastLegacyCiphertexts(c0, c1)} {
			a, b, err := iknpDecodeCiphertexts(frame, n)
			if err != nil || !reflect.DeepEqual(a, c0) || !reflect.DeepEqual(b, c1) {
				t.Fatalf("n=%d: %v", n, err)
			}
			if _, _, err := iknpDecodeCiphertexts(frame, n+1); err == nil {
				t.Fatal("wrong shape accepted")
			}
		}
		if n > 7 && len(iknpEncodeCiphertexts(c0, c1)) >= len(exactFastLegacyCiphertexts(c0, c1)) {
			t.Fatal("binary frame did not shrink")
		}
	}
	raw, _ := base64.StdEncoding.DecodeString(iknpEncodeCiphertexts(make([]ot.Label, 2), make([]ot.Label, 2)))
	bad := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint64(bad[8:16], ^uint64(0))
	for _, v := range [][]byte{raw[:7], raw[:10], raw[:len(raw)-1], append(raw, 0), bad} {
		if _, _, err := iknpDecodeCiphertexts(base64.StdEncoding.EncodeToString(v), 2); err == nil {
			t.Fatal("malformed frame accepted")
		}
	}
}

var exactFastWireSink string

func BenchmarkExactFastCiphertextCodec(b *testing.B) {
	for _, n := range []int{1000, 10000, 100000} {
		a, z := make([]ot.Label, n), make([]ot.Label, n)
		for _, mode := range []string{"legacy", "binary"} {
			b.Run(fmt.Sprintf("%s_labels%d", mode, n), func(b *testing.B) {
				encode := iknpEncodeCiphertexts
				if mode == "legacy" {
					encode = exactFastLegacyCiphertexts
				}
				frame := encode(a, z)
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					frame = encode(a, z)
					x, y, e := iknpDecodeCiphertexts(frame, n)
					if e != nil || len(x) != n || len(y) != n {
						b.Fatal(e)
					}
					exactFastWireSink = frame
				}
				b.ReportMetric(float64(len(frame)), "wire-B")
			})
		}
	}
}
