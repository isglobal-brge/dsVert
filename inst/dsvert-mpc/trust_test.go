package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestTrustPinnedAtFirstCall(t *testing.T) {
	sessionTrust = nil
	defer func() { sessionTrust = nil }()
	x := publicText(bytes.Repeat([]byte{27}, 32))
	request := func(values []string) []byte {
		frame, _ := json.Marshal(map[string]interface{}{"command": "trust", "data": map[string]interface{}{"values": values}})
		out, failed := executeSessionRequest(frame)
		if failed {
			t.Fatal("trust request failed")
		}
		return out
	}
	first := request([]string{x})
	if !bytes.Equal(first, request([]string{})) {
		t.Fatal("public list changed within a login")
	}
}

func TestTrustFormats(t *testing.T) {
	a, b := bytes.Repeat([]byte{27}, 32), bytes.Repeat([]byte{255}, 32)
	x, y := publicText(a), publicText(b)
	cases := [][]string{{x, y}, {x + ", " + y}, {"'" + x + ",\n" + y + "'"}, {"\"" + x + "\" \"" + y + "\""}, {x + "\t" + y}, {base64.StdEncoding.EncodeToString(a), base64.RawURLEncoding.EncodeToString(b)}}
	for _, c := range cases {
		got, err := parseTrust(c)
		if err != nil || len(got) != 2 || !got[string(a)] || !got[string(b)] {
			t.Fatal("list formats", err)
		}
	}
	got, err := parseTrust([]string{x, base64.StdEncoding.EncodeToString(a)})
	if err != nil || len(got) != 1 {
		t.Fatal("decoded equality")
	}
	if _, err := parseTrust([]string{"not a key"}); err == nil {
		t.Fatal("invalid public list")
	}
	got, err = parseTrust(nil)
	if err != nil || len(got) != 0 {
		t.Fatal("unconfigured discovery")
	}
}
