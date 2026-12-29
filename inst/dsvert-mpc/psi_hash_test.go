package main

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/bytemare/ecc"
)

func TestHashToP256RFC9380(t *testing.T) {
	// RFC 9380, Appendix J.1.1 (compressed SEC 1 encodings).
	for _, tc := range []struct{ msg, want string }{
		{"", "032c15230b26dbc6fc9a37051158c95b79656e17a1a920b11394ca91c44247d3e4"},
		{"abc", "020bb8b87485551aa43ed54f009230450b492fead5f1cc91658775dac4a3388a0f"},
		{"abcdef0123456789", "0365038ac8f2b1def042a5df0b33b1f4eca6bff7cb0f9c6c1526811864e544ed80"},
	} {
		p, err := ecc.P256Sha256.HashToGroup([]byte(tc.msg), []byte("QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_"))
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(p.Encode()); got != tc.want {
			t.Fatalf("%q: got %s, want %s", tc.msg, got, tc.want)
		}
	}
}

func TestHashToP256TranscriptCompatibility(t *testing.T) {
	// Captured from the previous mapping using the deployed dsVert DST.
	for _, tc := range []struct{ msg, want string }{
		{"", "03236a35743f15b845867cade17e8d5c38bd5160222e73f6afcb533569bd2cc05b"},
		{"abc", "03ff03e1070dd347ec0b0df916241a63da47ffa1f15747db9f08a1353ee6933886"},
		{"dsVert-PSI-v4patient-00042", "0269ea92a8aba008b565dc5ec0d9c375ea8292ef7980549523195ddb537b796c2f"},
	} {
		p, err := hashToP256PointBytes([]byte(tc.msg))
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(p.Encode()); got != tc.want {
			t.Fatalf("%q: changed transcript: %s", tc.msg, got)
		}
		masked, err := maskP256PointBytes([]byte(tc.msg), []byte{1})
		if err != nil || !bytes.Equal(masked, p.Encode()) {
			t.Fatalf("masking integration: %x, %v", masked, err)
		}
	}
}

func TestHashToP256MaskCommutativity(t *testing.T) {
	a, b := ecc.P256Sha256.NewScalar(), ecc.P256Sha256.NewScalar()
	a.SetUInt64(7)
	b.SetUInt64(11)
	x, err := maskP256PointBytes([]byte("patient-A"), a.Encode())
	if err != nil {
		t.Fatal(err)
	}
	y, err := maskP256PointBytes([]byte("patient-A"), b.Encode())
	if err != nil {
		t.Fatal(err)
	}
	px, py := ecc.P256Sha256.NewElement(), ecc.P256Sha256.NewElement()
	if err := px.Decode(x); err != nil {
		t.Fatal(err)
	}
	if err := py.Decode(y); err != nil {
		t.Fatal(err)
	}
	if !px.Multiply(b).Equal(py.Multiply(a)) {
		t.Fatal("masking order changed intersection")
	}
	for _, scalar := range [][]byte{nil, {0}, bytes.Repeat([]byte{255}, 32), make([]byte, 33)} {
		if _, err := maskP256PointBytes([]byte("id"), scalar); err == nil {
			t.Fatal("invalid scalar accepted")
		}
	}
}
