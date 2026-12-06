package main

import (
	"bytes"
	"encoding/base64"
	"reflect"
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

func TestResidentBeaverPreservesPartyBitsAndBundleBytes(t *testing.T) {
	previous := sessionShares
	sessionShares, _ = newResidentShareStore()
	defer func() { sessionShares.close(""); sessionShares = previous }()
	call := func(command string, args map[string]interface{}) map[string]interface{} {
		frame, err := encodeBinaryFrame(map[string]interface{}{"command": command, "data": args})
		if err != nil {
			t.Fatal(err)
		}
		response, failed := executeSessionRequest(frame)
		value, err := decodeBinaryFrame(response)
		if failed || err != nil {
			t.Fatalf("%s: %v %v", command, value, err)
		}
		return value.(map[string]interface{})
	}
	resident := func(scope, command string, args map[string]interface{}) map[string]interface{} {
		return call("session-share", map[string]interface{}{"action": "call", "scope": scope, "command": command, "arguments": args})
	}
	put := func(scope, encoded string) string {
		raw, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		h, err := sessionShares.put(scope, raw)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	keys := call("transport-keygen", map[string]interface{}{})
	for _, ring := range []string{"ring63", "ring127"} {
		fb := 20
		if ring == "ring127" {
			fb = 50
		}
		x := call("k2-float-to-fp", map[string]interface{}{"values": []float64{-.25, .5, 1.125}, "ring": ring, "frac_bits": fb})["fp_data"]
		xs := call("k2-split-fp-share", map[string]interface{}{"data_fp": x, "n": 3, "ring": ring})
		ys := call("k2-split-fp-share", map[string]interface{}{"data_fp": x, "n": 3, "ring": ring})
		// Dealer generation exists only in this native test fixture. Fitting
		// still obtains its triples through the existing two-party OT route.
		var triples [2]string
		if ring == "ring127" {
			a, b := SampleBeaverTripleVector127(3, NewRing127(fb))
			triples = [2]string{encodeTripleBlob127(a), encodeTripleBlob127(b)}
		} else {
			a, b := SampleBeaverTripleVector(3, NewRing63(fb))
			triples = [2]string{encodeTripleBlob(a), encodeTripleBlob(b)}
		}
		var legacyArgs, residentArgs [2]map[string]interface{}
		var masks [2]map[string]interface{}
		for i, part := range []string{"own_share", "peer_share"} {
			scope := []string{"A", "B"}[i]
			legacyArgs[i] = map[string]interface{}{"x_fp": xs[part], "y_fp": ys[part], "triple_blob": triples[i], "n": 3, "frac_bits": fb, "ring": ring}
			residentArgs[i] = map[string]interface{}{}
			for k, v := range legacyArgs[i] {
				residentArgs[i][k] = v
			}
			for _, key := range []string{"x_fp", "y_fp", "triple_blob"} {
				residentArgs[i][key] = put(scope, legacyArgs[i][key].(string))
			}
			masks[i] = call("k2-beaver-vecmul-round1", legacyArgs[i])
			got := resident(scope, "k2-beaver-vecmul-round1", residentArgs[i])
			bundle := map[string]string{}
			for _, field := range []string{"d_fp", "e_fp"} {
				raw, err := sessionShares.get(scope, got[field].(string))
				if err != nil || base64.StdEncoding.EncodeToString(raw) != masks[i][field] {
					t.Fatal("masked bits changed", err)
				}
				bundle[field] = got[field].(string)
			}
			sealed := call("session-share", map[string]interface{}{"action": "seal-bundle", "scope": scope, "bundle": bundle, "recipient_pk": keys["public_key"]})["sealed"]
			peer := []string{"B", "A"}[i]
			opened := call("session-share", map[string]interface{}{"action": "open-bundle", "scope": peer, "sealed": sealed, "recipient_sk": keys["secret_key"]})["bundle"].(map[string]interface{})
			for field, h := range opened {
				raw, err := sessionShares.get(peer, h.(string))
				if err != nil || base64.StdEncoding.EncodeToString(raw) != masks[i][field] {
					t.Fatal("bundle changed bytes", err)
				}
			}
		}
		for i, scope := range []string{"A", "B"} {
			for _, args := range []map[string]interface{}{legacyArgs[i], residentArgs[i]} {
				args["peer_d_fp"] = masks[1-i]["d_fp"]
				args["peer_e_fp"] = masks[1-i]["e_fp"]
				args["is_party0"] = i == 0
			}
			want := call("k2-beaver-vecmul-round2", legacyArgs[i])
			got := resident(scope, "k2-beaver-vecmul-round2", residentArgs[i])
			h := got["z_fp"].(string)
			raw, err := sessionShares.get(scope, h)
			if err != nil || base64.StdEncoding.EncodeToString(raw) != want["z_fp"] {
				t.Fatal("product bits changed", err)
			}
			actualSum := resident(scope, "k2-fp-sum", map[string]interface{}{"fp_data": h, "ring": ring})
			expectedSum := call("k2-fp-sum", map[string]interface{}{"fp_data": want["z_fp"], "ring": ring})
			if !reflect.DeepEqual(actualSum, expectedSum) {
				t.Fatal("aggregate bits changed")
			}
			backing := sessionShares.values[h].data
			call("session-share", map[string]interface{}{"action": "drop", "scope": scope, "handles": []string{h}})
			if !bytes.Equal(backing, make([]byte, len(backing))) {
				t.Fatal("drop did not wipe")
			}
		}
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
