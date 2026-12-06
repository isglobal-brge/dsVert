package main

import (
	"bytes"
	"encoding/base64"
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

func TestResidentArithmeticMatchesLegacyBits(t *testing.T) {
	previous := sessionShares
	defer func() { sessionShares.close(""); sessionShares = previous }()
	var err error
	sessionShares, err = newResidentShareStore()
	if err != nil {
		t.Fatal(err)
	}
	call := func(action string, fields map[string]interface{}) map[string]interface{} {
		fields["scope"] = "analysis"
		fields["action"] = action
		request, _ := encodeBinaryFrame(map[string]interface{}{"command": "session-share", "data": fields})
		response, failed := executeSessionRequest(request)
		value, err := decodeBinaryFrame(response)
		if failed || err != nil {
			t.Fatalf("resident request failed: %#v %v", value, err)
		}
		return value.(map[string]interface{})
	}
	args := map[string]interface{}{"values": []float64{-.25, .5, 1.125}, "ring": "ring127", "frac_bits": 50}
	converted := call("call", map[string]interface{}{"command": "k2-float-to-fp", "arguments": args})["fp_data"].(string)
	doubled := call("call", map[string]interface{}{"command": "k2-fp-add", "arguments": map[string]interface{}{"a": converted, "b": converted, "ring": "ring127", "frac_bits": 50}})["result"].(string)
	got, err := sessionShares.get("analysis", doubled)
	if err != nil {
		t.Fatal(err)
	}
	want, err := encodeK2FloatToFP(K2FloatToFPInput{Values: []float64{-.5, 1, 2.25}, Ring: "ring127", FracBits: 50})
	if err != nil {
		t.Fatal(err)
	}
	wantBytes, _ := base64.StdEncoding.DecodeString(want.FPData)
	if !bytes.Equal(got, wantBytes) {
		t.Fatal("resident addition changed bits")
	}
	if bytes.Contains([]byte(converted), wantBytes) {
		t.Fatal("share leaked in handle")
	}
	info := call("info", map[string]interface{}{"handle": doubled})
	if info["bytes"] != float64(48) {
		t.Fatal(info)
	}
	part := call("slice", map[string]interface{}{"handle": doubled, "offset": 16, "count": 16})["handle"].(string)
	partBytes, _ := sessionShares.get("analysis", part)
	if !bytes.Equal(partBytes, wantBytes[16:32]) {
		t.Fatal("slice changed bits")
	}
	joined := call("concat", map[string]interface{}{"handles": []string{part, part}})["handle"].(string)
	joinedBytes, _ := sessionShares.get("analysis", joined)
	if !bytes.Equal(joinedBytes, append(partBytes, partBytes...)) {
		t.Fatal("concat changed bits")
	}
	call("close", map[string]interface{}{})
	if len(sessionShares.values) != 0 {
		t.Fatal("close retained shares")
	}
}
