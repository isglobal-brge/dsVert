package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/big"
	"testing"
)

func TestSessionFramesRejectUnboundedAndTruncated(t *testing.T) {
	for _, size := range []uint32{0, sessionFrameLimit + 1, 0xffffffff} {
		var header [4]byte
		binary.BigEndian.PutUint32(header[:], size)
		if _, err := readSessionFrame(bytes.NewReader(header[:])); err == nil {
			t.Fatalf("accepted size %d", size)
		}
	}
	if _, err := readSessionFrame(bytes.NewReader([]byte{0, 0, 0, 4, 1})); err == nil {
		t.Fatal("accepted truncated frame")
	}
	var frame bytes.Buffer
	payload := bytes.Repeat([]byte{42}, 1024*1024)
	if err := writeSessionFrame(&frame, payload); err != nil {
		t.Fatal(err)
	}
	decoded, err := readSessionFrame(&frame)
	if err != nil || !bytes.Equal(decoded, payload) {
		t.Fatal("frame round trip failed", err)
	}
}

func TestSessionInteractiveJobsReuseProcessAndKeepResultsShared(t *testing.T) {
	spec := exactGCCircuitSpec{Operation: exactGCTruncateNearestEven,
		RingBits: 127, FracBits: 50, VectorLen: 3}
	x := []*big.Int{big.NewInt(0), new(big.Int).Lsh(big.NewInt(17), 49),
		exactGCEncodeSigned(new(big.Int).Lsh(big.NewInt(-19), 49), 127)}
	for round := 0; round < 2; round++ {
		a, b := exactGCTestSplit(newDeterministicRand(int64(401+round)), x, 127)
		left, right := exactGCTestRunWorkers(t, spec, a, b, true)
		l, err := exactGCDecodeWorkerShares(left.Share, spec)
		if err != nil {
			t.Fatal(err)
		}
		r, err := exactGCDecodeWorkerShares(right.Share, spec)
		if err != nil {
			t.Fatal(err)
		}
		for i := range x {
			got := exactGCReferenceReconstruct(l[i], r[i], 127)
			want := exactGCReferenceTruncateNearestEven(a[i], b[i], 127, 50)
			if got.Cmp(want) != 0 {
				t.Fatal("persistent circuit changed the result")
			}
		}
	}
}

type shortSessionWriter struct{}

func (shortSessionWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }
func TestSessionFrameRejectsShortWrites(t *testing.T) {
	if err := writeSessionFrame(shortSessionWriter{}, []byte{1, 2}); err != io.ErrShortWrite {
		t.Fatal("short write accepted", err)
	}
}

func TestSessionCommandsReuseChannelWithoutLeakingFailures(t *testing.T) {
	originalInput, originalOutput := commandInput, commandOutput
	for i := 0; i < 3; i++ {
		response, failed := executeSessionRequest([]byte(`{"command":"runtime-capabilities","data":{}}`))
		var decoded map[string]interface{}
		if failed || json.Unmarshal(response, &decoded) != nil || decoded["api_version"] != runtimeAPIVersion {
			t.Fatal("valid request failed", string(response))
		}
	}
	for _, request := range []string{
		`{"command":"session-worker","data":{}}`,
		`{"command":"exact-gc-worker","data":{}}`,
		`{"command":"unregistered","data":{"private":"must not appear"}}`,
		`{"command":"runtime-capabilities","data":{},"unexpected":1}`,
		`{"command":"runtime-capabilities","data":{}} {}`,
	} {
		response, failed := executeSessionRequest([]byte(request))
		var decoded ErrorOutput
		if !failed || json.Unmarshal(response, &decoded) != nil || decoded.Error == "" || bytes.Contains(response, []byte("must not appear")) {
			t.Fatal("failure did not discard private request")
		}
	}
	if commandInput != originalInput || commandOutput != originalOutput {
		t.Fatal("command IO was not restored")
	}
}
