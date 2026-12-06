package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math"
	"reflect"
	"testing"
)

func TestBinarySessionMatchesJSONCommands(t *testing.T) {
	cases := []struct {
		command string
		data    interface{}
	}{
		{"runtime-capabilities", map[string]interface{}{}},
		{"k2-float-to-fp", map[string]interface{}{"values": []float64{-1.25, 0, .1, 1.0 / 3}, "frac_bits": 20, "ring": "ring63"}},
		{"k2-float-to-fp", map[string]interface{}{"values": []float64{-1.25, 0, .1, 1.0 / 3}, "frac_bits": 50, "ring": "ring127"}},
		{"k2-sigmoid127-get-coeffs", map[string]interface{}{}},
		{"exact-gc-plan-mul", map[string]interface{}{"bound_x": "1", "bound_y": "1", "frac_bits": 50, "fixed_ring_bits": 127}},
	}
	for _, c := range cases {
		t.Run(c.command, func(t *testing.T) {
			request := map[string]interface{}{"command": c.command, "data": c.data}
			j, err := json.Marshal(request)
			if err != nil {
				t.Fatal(err)
			}
			b, err := encodeBinaryFrame(request)
			if err != nil {
				t.Fatal(err)
			}
			jout, jfailed := executeSessionRequest(j)
			bout, bfailed := executeSessionRequest(b)
			if jfailed != bfailed {
				t.Fatalf("failure differs: JSON=%s binary=%x", jout, bout)
			}
			var want interface{}
			if err = json.Unmarshal(jout, &want); err != nil {
				t.Fatal(err)
			}
			got, err := decodeBinaryFrame(bout)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("binary result differs: %#v != %#v", got, want)
			}
		})
	}
}

func TestBinaryFrameRejectsMalformedInput(t *testing.T) {
	valid, err := encodeBinaryFrame(map[string]interface{}{"x": []float64{1, 2}})
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; n < len(valid); n++ {
		if _, err := decodeBinaryFrame(valid[:n]); err == nil {
			t.Fatalf("accepted truncated length %d", n)
		}
	}
	badVersion := append([]byte(nil), valid...)
	badVersion[4] = 2
	for _, v := range [][]byte{badVersion, append(append([]byte(nil), valid...), 0), append(append([]byte(nil), sessionBinaryMagic...), 255)} {
		if _, err := decodeBinaryFrame(v); err == nil {
			t.Fatal("accepted malformed frame")
		}
	}
	for _, tag := range []byte{4, 5, 6, 7, 8, 9} {
		v := append(append([]byte(nil), sessionBinaryMagic...), tag, 255, 255, 255, 255)
		if _, err := decodeBinaryFrame(v); err == nil {
			t.Fatal("accepted oversized nested length")
		}
	}
	var w bytes.Buffer
	w.Write(sessionBinaryMagic)
	w.WriteByte(3)
	binary.Write(&w, binary.LittleEndian, math.Float64bits(math.Inf(1)))
	if _, err := decodeBinaryFrame(w.Bytes()); err == nil {
		t.Fatal("accepted nonfinite double")
	}
	// An invalid version receives a readable version refusal on the binary
	// channel, and the worker marks the connection failed.
	out, failed := executeSessionRequest(badVersion)
	if !failed {
		t.Fatal("bad version did not fail")
	}
	decoded, err := decodeBinaryFrame(out)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.(map[string]interface{})["error"] != "unsupported worker frame version" {
		t.Fatal(decoded)
	}
}

func TestPackedStringVectors(t *testing.T) {
	strings := []string{"", "é", "x\ny", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
	frame, err := encodeBinaryFrame(strings)
	if err != nil || frame[5] != 9 {
		t.Fatal(frame, err)
	}
	got, err := decodeBinaryFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]interface{}, len(strings))
	for i, s := range strings {
		want[i] = s
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatal(got)
	}
	var target []string
	if err := assignBinaryValue(reflect.ValueOf(&target).Elem(), got); err != nil || !reflect.DeepEqual(target, strings) {
		t.Fatal(target, err)
	}
	for n := 0; n < len(frame); n++ {
		if _, err := decodeBinaryFrame(frame[:n]); err == nil {
			t.Fatalf("accepted length %d", n)
		}
	}
	for _, at := range []int{9, 13, len(frame) - 1} {
		bad := append([]byte(nil), frame...)
		bad[at] = 255
		if _, err := decodeBinaryFrame(bad); err == nil {
			t.Fatalf("accepted corruption at %d", at)
		}
	}
	for _, list := range [][]string{{}, {""}, {string(bytes.Repeat([]byte{'x'}, 10001)), "end"}} {
		encoded, err := encodeBinaryFrame(list)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := decodeBinaryFrame(encoded)
		if err != nil {
			t.Fatal(err)
		}
		var result []string
		if err := assignBinaryValue(reflect.ValueOf(&result).Elem(), decoded); err != nil || !reflect.DeepEqual(result, list) {
			t.Fatal(result, err)
		}
	}
}

func TestBinaryFrameRoundTripAndBinding(t *testing.T) {
	value := map[string]interface{}{"empty": []interface{}{}, "none": nil, "boolean": true, "text": "é\nquoted\"", "nested": []interface{}{float64(2), "x"}}
	frame, err := encodeBinaryFrame(value)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeBinaryFrame(frame)
	if err != nil || !reflect.DeepEqual(got, value) {
		t.Fatal(got, err)
	}
	var target struct {
		N int `json:"n"`
	}
	if err := assignBinaryValue(reflect.ValueOf(&target).Elem(), map[string]interface{}{"n": 1.5}); err == nil {
		t.Fatal("fractional integer accepted")
	}
	if err := assignBinaryValue(reflect.ValueOf(&target).Elem(), map[string]interface{}{"n": float64(3)}); err != nil || target.N != 3 {
		t.Fatal(target, err)
	}
}
