package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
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
