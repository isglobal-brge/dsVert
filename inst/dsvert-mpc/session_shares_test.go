package main

import (
	"bytes"
	"testing"
)

func TestResidentSharesAuthenticateScopeAndLifetime(t *testing.T) {
	s, err := newResidentShareStore()
	if err != nil {
		t.Fatal(err)
	}
	defer s.close("")
	raw := bytes.Repeat([]byte{123}, 32)
	h, err := s.put("analysis-A", raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.get("analysis-A", h)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal(err)
	}
	got[0] = 0
	again, _ := s.get("analysis-A", h)
	if !bytes.Equal(again, raw) {
		t.Fatal("mutable handle")
	}
	if _, err = s.get("analysis-B", h); err == nil {
		t.Fatal("cross analysis handle accepted")
	}
	tampered := []byte(h)
	tampered[len(tampered)-1] ^= 1
	if _, err = s.get("analysis-A", string(tampered)); err == nil {
		t.Fatal("tampered handle accepted")
	}
	s2, _ := newResidentShareStore()
	defer s2.close("")
	if _, err = s2.get("analysis-A", h); err == nil {
		t.Fatal("restarted worker accepted old handle")
	}
	backing := s.values[h].data
	s.close("analysis-A")
	if _, err = s.get("analysis-A", h); err == nil {
		t.Fatal("closed handle accepted")
	}
	if !bytes.Equal(backing, make([]byte, len(backing))) || s.bytes != 0 {
		t.Fatal("share was not wiped")
	}
}
