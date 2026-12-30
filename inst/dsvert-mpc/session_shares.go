package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
)

// Handles are capabilities for immutable bytes, bound to an analysis and one
// authenticated worker lifetime. No recovery, persistence or cross-worker lookup
// exists. Dropping an analysis explicitly wipes every backing byte buffer.
type residentShare struct {
	scope string
	data  []byte
}
type residentShareStore struct {
	sync.Mutex
	key    [32]byte
	values map[string]residentShare
	bytes  int
}

const residentShareLimit = 512 << 20

func newResidentShareStore() (*residentShareStore, error) {
	s := &residentShareStore{values: make(map[string]residentShare)}
	_, err := rand.Read(s.key[:])
	return s, err
}
func (s *residentShareStore) put(scope string, data []byte) (string, error) {
	s.Lock()
	defer s.Unlock()
	if scope == "" || len(scope) > 256 || len(s.values) >= 65536 || len(data) > residentShareLimit-s.bytes {
		return "", fmt.Errorf("resident share capacity or scope")
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, s.key[:])
	m.Write([]byte(scope))
	m.Write([]byte{0})
	m.Write(nonce[:])
	handle := "dsvh1_" + hex.EncodeToString(nonce[:]) + "_" + hex.EncodeToString(m.Sum(nil))
	s.values[handle] = residentShare{scope: scope, data: append([]byte(nil), data...)}
	s.bytes += len(data)
	return handle, nil
}
func (s *residentShareStore) get(scope, handle string) ([]byte, error) {
	s.Lock()
	defer s.Unlock()
	if len(handle) != 135 || !strings.HasPrefix(handle, "dsvh1_") || handle[70] != '_' {
		return nil, fmt.Errorf("invalid resident share handle")
	}
	nonce, err := hex.DecodeString(handle[6:70])
	if err != nil {
		return nil, fmt.Errorf("invalid resident share handle")
	}
	sig, err := hex.DecodeString(handle[71:])
	if err != nil {
		return nil, fmt.Errorf("invalid resident share handle")
	}
	m := hmac.New(sha256.New, s.key[:])
	m.Write([]byte(scope))
	m.Write([]byte{0})
	m.Write(nonce)
	if !hmac.Equal(sig, m.Sum(nil)) {
		return nil, fmt.Errorf("resident share scope authentication failed")
	}
	v, ok := s.values[handle]
	if !ok || v.scope != scope {
		return nil, fmt.Errorf("resident share is unavailable; restart analysis")
	}
	return append([]byte(nil), v.data...), nil
}
func (s *residentShareStore) close(scope string) {
	s.Lock()
	defer s.Unlock()
	for k, v := range s.values {
		if scope == "" || v.scope == scope {
			clear(v.data)
			s.bytes -= len(v.data)
			delete(s.values, k)
		}
	}
	if scope == "" {
		clear(s.key[:])
	}
}
