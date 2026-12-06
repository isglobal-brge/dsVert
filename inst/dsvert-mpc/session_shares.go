package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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

var sessionShares *residentShareStore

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
func (s *residentShareStore) drop(scope, handle string) error {
	raw, err := s.get(scope, handle)
	if err != nil {
		return err
	}
	clear(raw)
	s.Lock()
	defer s.Unlock()
	v, ok := s.values[handle]
	if ok {
		clear(v.data)
		s.bytes -= len(v.data)
		delete(s.values, handle)
	}
	return nil
}
func (s *residentShareStore) expand(scope string, value interface{}) (interface{}, error) {
	switch v := value.(type) {
	case string:
		if strings.HasPrefix(v, "dsvh1_") {
			raw, err := s.get(scope, v)
			if err != nil {
				return nil, err
			}
			defer clear(raw)
			return base64.StdEncoding.EncodeToString(raw), nil
		}
		return v, nil
	case []interface{}:
		out := make([]interface{}, len(v))
		for i, item := range v {
			var err error
			out[i], err = s.expand(scope, item)
			if err != nil {
				return nil, err
			}
		}
		return out, nil
	case map[string]interface{}:
		out := make(map[string]interface{}, len(v))
		for k, item := range v {
			var err error
			out[k], err = s.expand(scope, item)
			if err != nil {
				return nil, err
			}
		}
		return out, nil
	default:
		return value, nil
	}
}

var residentOutputFields = map[string][]string{
	"k2-float-to-fp": {"fp_data"}, "k2-split-fp-share": {"own_share", "peer_share"},
	"k2-fp-add": {"result"}, "k2-fp-sub": {"result"}, "k2-fp-vec-mul": {"result"},
	"k2-fp-cumsum": {"result"}, "k2-fp-permute-share": {"result"}, "k2-fp-permute": {"fp_data"},
	"k2-fp-column-concat": {"result"}, "k2-fp-extract-column": {"result"},
	"k2-compute-eta-fp":         {"eta_fp", "x_full_fp"},
	"k2-ring127-affine-combine": {"result"}, "k2-ring127-local-scale-share": {"result"},
	"k2-beaver-vecmul-round1":       {"d_fp", "e_fp"},
	"k2-beaver-vecmul-round2":       {"z_fp"},
	"k2-ot-beaver-sample":           {"a", "b", "b_expanded"},
	"k2-ot-beaver-finalize":         {"triple_blob", "a", "b", "c"},
	"k2-ot-mul-sender-setup":        {"secret_setup"},
	"k2-ot-mul-receiver-choices":    {"choice_bundle"},
	"k2-ot-mul-sender-encrypt":      {"sender_share"},
	"k2-ot-mul-receiver-decrypt":    {"receiver_share"},
	"k2-iknp-base-receiver-setup":   {"receiver_state"},
	"k2-iknp-base-sender-choices":   {"sender_state"},
	"k2-iknp-base-receiver-encrypt": {},
	"k2-iknp-base-sender-finalize":  {"sender_state"},
	"k2-iknp-receiver-extend":       {"receiver_extend_state"},
	"k2-iknp-sender-encrypt":        {"sender_share"},
	"k2-iknp-receiver-decrypt":      {"receiver_share"},
}

// This command is available only on the already authenticated local channel.
// R owns admission and aggregate authorization; no DataSHIELD endpoint exposes
// arbitrary runtime dispatch or direct byte retrieval.
func handleSessionShare() {
	if !commandSessionActive || sessionShares == nil {
		mpcFatalError("resident shares require an authenticated worker")
	}
	var input struct {
		Scope       string                 `json:"scope"`
		Action      string                 `json:"action"`
		Handle      string                 `json:"handle"`
		Data        string                 `json:"data"`
		Command     string                 `json:"command"`
		Arguments   map[string]interface{} `json:"arguments"`
		Handles     []string               `json:"handles"`
		Bundle      map[string]string      `json:"bundle"`
		Offset      int                    `json:"offset"`
		Count       int                    `json:"count"`
		RecipientPK string                 `json:"recipient_pk"`
		RecipientSK string                 `json:"recipient_sk"`
		Sealed      string                 `json:"sealed"`
		Text        bool                   `json:"text"`
	}
	mpcReadInput(&input)
	if input.Scope == "" || len(input.Scope) > 256 {
		mpcFatalError("invalid resident scope")
	}
	put := func(raw []byte) string {
		h, err := sessionShares.put(input.Scope, raw)
		if err != nil {
			mpcFatalError(err.Error())
		}
		return h
	}
	get := func(h string) []byte {
		v, err := sessionShares.get(input.Scope, h)
		if err != nil {
			mpcFatalError(err.Error())
		}
		return v
	}
	switch input.Action {
	case "drop":
		for _, h := range input.Handles {
			if err := sessionShares.drop(input.Scope, h); err != nil {
				mpcFatalError(err.Error())
			}
		}
		mpcWriteOutput(map[string]interface{}{"dropped": true})
	case "seal-bundle":
		if len(input.Bundle) < 1 || len(input.Bundle) > 4096 {
			mpcFatalError("invalid resident bundle size")
		}
		values := make(map[string]interface{}, len(input.Bundle))
		defer func() {
			for _, v := range values {
				clear(v.([]byte))
			}
		}()
		for name, h := range input.Bundle {
			if name == "" || len(name) > 1024 {
				mpcFatalError("invalid resident bundle name")
			}
			values[name] = get(h)
		}
		raw, err := encodeBinaryFrame(map[string]interface{}{"version": "dsvert-resident-bundle-v1", "shares": values})
		if err != nil {
			mpcFatalError("invalid resident bundle")
		}
		defer clear(raw)
		pk, err := base64.StdEncoding.Strict().DecodeString(input.RecipientPK)
		if err != nil {
			mpcFatalError("invalid resident recipient")
		}
		sealed, err := transportEncryptBytes(raw, pk)
		if err != nil {
			mpcFatalError("resident bundle sealing failed")
		}
		mpcWriteOutput(map[string]interface{}{"sealed": base64.StdEncoding.EncodeToString(sealed)})
	case "open-bundle":
		sealed, err := base64.StdEncoding.Strict().DecodeString(input.Sealed)
		if err != nil {
			mpcFatalError("invalid resident sealed input")
		}
		sk, err := base64.StdEncoding.Strict().DecodeString(input.RecipientSK)
		if err != nil {
			mpcFatalError("invalid resident recipient")
		}
		defer clear(sk)
		raw, err := transportDecryptBytes(sealed, sk)
		if err != nil {
			mpcFatalError("resident bundle opening failed")
		}
		defer clear(raw)
		value, err := decodeBinaryFrame(raw)
		if err != nil {
			mpcFatalError("invalid resident bundle frame")
		}
		bundle, ok := value.(map[string]interface{})
		if !ok || len(bundle) != 2 || bundle["version"] != "dsvert-resident-bundle-v1" {
			mpcFatalError("unsupported resident bundle version")
		}
		values, ok := bundle["shares"].(map[string]interface{})
		if !ok || len(values) < 1 || len(values) > 4096 {
			mpcFatalError("invalid resident bundle size")
		}
		handles := make(map[string]interface{}, len(values))
		for name, v := range values {
			encoded, ok := v.(string)
			if !ok || name == "" || len(name) > 1024 {
				mpcFatalError("invalid resident bundle field")
			}
			decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
			if err != nil {
				mpcFatalError("invalid resident bundle bytes")
			}
			handles[name] = put(decoded)
			clear(decoded)
		}
		mpcWriteOutput(map[string]interface{}{"bundle": handles})
	case "close":
		sessionShares.close(input.Scope)
		mpcWriteOutput(map[string]interface{}{"closed": true})
	case "put":
		raw, err := base64.StdEncoding.Strict().DecodeString(input.Data)
		if err != nil {
			mpcFatalError("invalid resident input")
		}
		defer clear(raw)
		mpcWriteOutput(map[string]interface{}{"handle": put(raw)})
	case "info":
		raw := get(input.Handle)
		defer clear(raw)
		hash := sha256.Sum256(raw)
		mpcWriteOutput(map[string]interface{}{"bytes": len(raw), "sha256": hex.EncodeToString(hash[:])})
	case "slice":
		raw := get(input.Handle)
		defer clear(raw)
		if input.Offset < 0 || input.Count < 0 || input.Offset > len(raw) || input.Count > len(raw)-input.Offset {
			mpcFatalError("invalid resident slice")
		}
		mpcWriteOutput(map[string]interface{}{"handle": put(raw[input.Offset : input.Offset+input.Count])})
	case "concat":
		var raw []byte
		defer func() { clear(raw) }()
		for _, h := range input.Handles {
			v := get(h)
			if len(v) > sessionFrameLimit-len(raw) {
				clear(v)
				mpcFatalError("resident concat limit")
			}
			raw = append(raw, v...)
			clear(v)
		}
		mpcWriteOutput(map[string]interface{}{"handle": put(raw)})
	case "seal":
		raw := get(input.Handle)
		defer clear(raw)
		if input.Text {
			raw = append([]byte(nil), []byte(base64.StdEncoding.EncodeToString(raw))...)
			defer clear(raw)
		}
		pk, err := base64.StdEncoding.Strict().DecodeString(input.RecipientPK)
		if err != nil {
			mpcFatalError("invalid resident recipient")
		}
		sealed, err := transportEncryptBytes(raw, pk)
		if err != nil {
			mpcFatalError("resident sealing failed")
		}
		mpcWriteOutput(map[string]interface{}{"sealed": base64.StdEncoding.EncodeToString(sealed)})
	case "open":
		sealed, err := base64.StdEncoding.Strict().DecodeString(input.Sealed)
		if err != nil {
			mpcFatalError("invalid resident sealed input")
		}
		sk, err := base64.StdEncoding.Strict().DecodeString(input.RecipientSK)
		if err != nil {
			mpcFatalError("invalid resident recipient")
		}
		defer clear(sk)
		raw, err := transportDecryptBytes(sealed, sk)
		if err != nil {
			mpcFatalError("resident opening failed")
		}
		defer clear(raw)
		if input.Text {
			raw, err = base64.StdEncoding.Strict().DecodeString(string(raw))
			if err != nil {
				mpcFatalError("invalid resident share text")
			}
			defer clear(raw)
		}
		mpcWriteOutput(map[string]interface{}{"handle": put(raw)})
	case "call":
		fields, allowed := residentOutputFields[input.Command]
		if !allowed && input.Command != "k2-fp-sum" && input.Command != "k2-fp-strided-sum" {
			mpcFatalError("unsupported resident arithmetic command")
		}
		args, err := sessionShares.expand(input.Scope, input.Arguments)
		if err != nil {
			mpcFatalError(err.Error())
		}
		frame, err := encodeBinaryFrame(map[string]interface{}{"command": input.Command, "data": args})
		if err != nil {
			mpcFatalError("invalid resident command")
		}
		defer clear(frame)
		response, failed := executeSessionRequest(frame)
		defer clear(response)
		if failed {
			mpcFatalError("resident arithmetic failed")
		}
		value, err := decodeBinaryFrame(response)
		if err != nil {
			mpcFatalError("invalid resident result")
		}
		result, ok := value.(map[string]interface{})
		if !ok || result["error"] != nil {
			mpcFatalError("resident arithmetic failed")
		}
		for _, field := range fields {
			v, exists := result[field]
			if !exists {
				continue
			}
			text, ok := v.(string)
			if !ok {
				mpcFatalError("invalid resident result type")
			}
			raw, err := base64.StdEncoding.Strict().DecodeString(text)
			if err != nil {
				mpcFatalError("invalid resident result encoding")
			}
			result[field] = put(raw)
			clear(raw)
		}
		mpcWriteOutput(result)
	default:
		mpcFatalError("invalid resident action")
	}
}
