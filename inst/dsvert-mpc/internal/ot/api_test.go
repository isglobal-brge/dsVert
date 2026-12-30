package ot

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/markkurossi/mpc/ot"
)

func TestCheckedExtensionPadding(t *testing.T) {
	for _, n := range []int{1, 7, 64, 319, 320, 321, 512, 1024, 16384} {
		wires, err := RandomBaseWires()
		if err != nil {
			t.Fatal(err)
		}
		delta, err := ot.NewLabel(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		base := make([]ot.Label, Security)
		for i := range base {
			base[i] = wires[i].L0
			if delta.Bit(i) == 1 {
				base[i] = wires[i].L1
			}
		}
		choices := make([]bool, n)
		for i := range choices {
			choices[i] = i%3 == 1
		}
		tile, err := NewReceiverTile()
		if err != nil {
			t.Fatal(err)
		}
		domain := "padded-functional-fixture"
		recv, u, check, err := tile.Extend(wires, choices, n, "field", domain)
		if err != nil {
			t.Fatal(err)
		}
		if len(u) != Security*((n+192+7)/8) {
			t.Fatalf("padding missing at %d: %d bytes", n, len(u))
		}
		// The full kernel transcript has exactly 192 extra rows; the API exposes
		// only useful OTs, with no suffix available via the slice capacity.
		full, all, same, err := tile.extend(wires, choices, domain)
		if err != nil || len(all) != n+192 || len(full) != n+192 || !bytes.Equal(u, same) {
			t.Fatal("padded transcript differs")
		}
		x, v := iknpReceiverKOSCheck(full, all, u, n, "field", domain)
		if check != iknpKOSEncode(x, v) {
			t.Fatal("check did not include padding")
		}
		sender, err := ExtendSender(base, delta, u, n, n, "field", domain, check)
		if err != nil {
			t.Fatal(err)
		}
		if len(recv) != n || cap(recv) != n || len(sender) != n || cap(sender) != n {
			t.Fatal("padding exposed as usable OT")
		}
		for i := range sender {
			want := recv[i]
			if choices[i] {
				want.Xor(delta)
			}
			if sender[i] != want {
				t.Fatal("label correlation differs")
			}
		}
		regenerated, rows, err := tile.Regenerate(wires, choices, domain)
		if err != nil || len(rows) != n || cap(rows) != n {
			t.Fatal("regeneration shape differs")
		}
		for i := range regenerated {
			if regenerated[i] != recv[i] {
				t.Fatal("regenerated labels differ")
			}
		}
		if out, err := ExtendSender(base, delta, u, n, n, "field", domain, ""); err == nil || out != nil {
			t.Fatal("missing check returned labels")
		}
		if _, _, err := tile.Regenerate(wires, choices, domain+"/other"); err == nil {
			t.Fatal("tile reused across domains")
		}
		tile.Clear()
		if _, _, err := tile.Regenerate(wires, choices, domain); err == nil {
			t.Fatal("cleared tile regenerated")
		}
		// The ordinary MASCOT API also pads, with fresh randomness on every call.
		_, u2, c2, err := ExtendReceiver(wires, choices, n, "field", domain+"/fresh")
		if err != nil || len(u2) != len(u) {
			t.Fatal("ordinary extension omitted padding")
		}
		if _, err := ExtendSender(base, delta, u2, n, n, "field", domain+"/fresh", c2); err != nil {
			t.Fatal(err)
		}
	}
}
