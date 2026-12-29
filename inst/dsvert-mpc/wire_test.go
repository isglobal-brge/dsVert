package main

import (
	"bytes"
	"encoding/base64"
	"reflect"
	"testing"

	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
)

func TestBinaryPacketRoundTrip(t *testing.T) {
	p := packet{Sender: "owner A", Recipient: "owner B", Step: "model/step", Number: ^uint64(0), Nonce: []byte("twelve bytes"), Data: bytes.Repeat([]byte{0, 1, 2, 255}, 4096)}
	encoded := token(p)
	var got packet
	if err := untoken(encoded, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, p) {
		t.Fatal("packet fields changed")
	}
	oldLength := len(base64.RawURLEncoding.EncodeToString(canonical(p)))
	if len(encoded)*100 > oldLength*77 {
		t.Fatalf("packet encoding retained redundant base64: %d / %d", len(encoded), oldLength)
	}
}

func TestBinaryCrossStructuresRoundTrip(t *testing.T) {
	blob := bytes.Repeat([]byte{0, 19, 43, 255}, 1024)
	k := xsum.KeyLane{Public: blob, Packing: [][][]byte{nil, {}, {blob, {}, nil}}}
	cases := []struct{ value, destination interface{} }{
		{k, &xsum.KeyLane{}},
		{xsum.Keys{k, {Public: []byte{}, Packing: nil}}, new(xsum.Keys)},
		{xsum.Upload{ID: ^uint64(0), Main: [][]byte{blob, nil, {}}, Check: [][]byte{blob}}, &xsum.Upload{}},
		{xsum.Request{Main: [][]byte{blob}, Check: [][]byte{}, DirectMain: [][][]byte{{blob, nil}, {}}, DirectCheck: nil}, &xsum.Request{}},
	}
	for _, c := range cases {
		encoded, ok := crossBinary(c.value)
		if !ok {
			t.Fatal("missing typed encoder")
		}
		matched, err := readCrossBinary(encoded, c.destination)
		if !matched || err != nil {
			t.Fatalf("typed decode: %v", err)
		}
		if !reflect.DeepEqual(c.value, reflect.ValueOf(c.destination).Elem().Interface()) {
			t.Fatalf("%T changed fields", c.value)
		}
		if len(encoded)*100 > len(canonical(c.value))*77 {
			t.Fatalf("%T retained redundant base64", c.value)
		}
	}
}
