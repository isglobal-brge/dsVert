package ot

import (
	"testing"
)

func TestCheckedExtensionAPI(t *testing.T) {
	for _, n := range []int{1, 64, 1024, 16384} {
		// Reuse the retained honest transcript fixture for base-seed correlations.
		recv, _, choices, u, delta, domain, base := iknpKOSTranscript(t, n)
		x, v := iknpReceiverKOSCheck(recv, choices, u, n, "field-256", domain)
		labels, err := ExtendSender(base, delta, u, n, n, "field-256", domain, iknpKOSEncode(x, v))
		if err != nil {
			t.Fatal(err)
		}
		for i := range labels {
			want := recv[i]
			if choices[i] {
				want.Xor(delta)
			}
			if labels[i] != want {
				t.Fatal("label correlation differs")
			}
		}
		if out, err := ExtendSender(base, delta, u, n, n, "field-256", domain, ""); err == nil || out != nil {
			t.Fatal("missing required check returned labels")
		}
	}
}
