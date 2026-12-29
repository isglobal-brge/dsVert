package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"

	"golang.org/x/crypto/hkdf"
)

type helloBody struct {
	Session      string `json:"session"`
	Key          string `json:"key"`
	Temp         []byte `json:"temp"`
	Nonce        []byte `json:"nonce"`
	Data         string `json:"data"`
	ID           string `json:"id"`
	PrivacyLevel string `json:"privacy_control_level"`
}
type hello struct {
	Body      helloBody `json:"body"`
	Signature []byte    `json:"signature"`
}
type member struct {
	Key        string `json:"key"`
	Connection string `json:"connection"`
	Data       string `json:"data"`
	ID         string `json:"id"`
}
type alignmentPlan struct {
	Purpose string   `json:"purpose"`
	Open    string   `json:"open"`
	Members []member `json:"members"`
}
type packet struct {
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	Step      string `json:"step"`
	Number    uint64 `json:"number"`
	Nonce     []byte `json:"nonce"`
	Data      []byte `json:"data"`
}
type federation struct {
	chainKeys  map[[32]byte]*chainEpoch
	chainClock uint64
	match      *alignment
	root       string
	self       hello
	secret     *ecdh.PrivateKey
	peers      map[string]hello
	plan       alignmentPlan
	context    []byte
	sent       map[string]uint64
	received   map[string]uint64
	ready      bool
}

var federations = map[string]*federation{}

func canonical(v interface{}) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic("invalid local encoding")
	}
	return b
}
func token(v interface{}) string {
	if p, ok := v.(packet); ok {
		return packetToken(p)
	}
	return base64.RawURLEncoding.EncodeToString(canonical(v))
}
func untoken(s string, v interface{}) error {
	if p, ok := v.(*packet); ok {
		return readPacket(s, p)
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return errors.New("Invalid protocol message")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err = d.Decode(v); err != nil {
		return errors.New("Invalid protocol message")
	}
	if d.Decode(new(interface{})) != io.EOF {
		return errors.New("Invalid protocol message")
	}
	return nil
}
func validPrivacyLevel(level string) bool {
	switch level {
	case "permissive", "avocado", "banana", "carrot", "non-permissive":
		return true
	}
	return false
}

func newFederation(root, session, data, id, privacyLevel string) (*federation, error) {
	if !validPrivacyLevel(privacyLevel) {
		return nil, errors.New("Invalid or missing datashield.privacyControlLevel; ask the server administrator to configure it")
	}
	key, _, err := serviceKey(root)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	e, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, errors.New("Secure randomness is unavailable")
	}
	nonce := make([]byte, 32)
	if _, err = rand.Read(nonce); err != nil {
		return nil, errors.New("Secure randomness is unavailable")
	}
	h := hello{Body: helloBody{session, publicText(key.Public().(ed25519.PublicKey)), e.PublicKey().Bytes(), nonce, data, id, privacyLevel}}
	h.Signature = ed25519.Sign(key, append([]byte("dsVert hello v2\x00"), canonical(h.Body)...))
	return &federation{root: root, self: h, secret: e, sent: map[string]uint64{}, received: map[string]uint64{}}, nil
}
func (f *federation) bind(hellos []hello, plan alignmentPlan, trusted map[string]bool) error {
	if len(f.context) > 0 {
		return errors.New("This session key already has a federation; start a fresh alignment")
	}
	if len(hellos) < 2 || plan.Purpose != "alignment" || plan.Open != "common-count" || len(plan.Members) != len(hellos) {
		return errors.New("Invalid alignment plan")
	}
	peers := map[string]hello{}
	for _, h := range hellos {
		key, err := publicBytes(h.Body.Key)
		if err != nil {
			return err
		}
		h.Body.Key = publicText(key)
		if h.Body.Session != f.self.Body.Session || len(h.Body.Nonce) != 32 || len(h.Body.Temp) != 32 || !ed25519.Verify(key, append([]byte("dsVert hello v2\x00"), canonical(h.Body)...), h.Signature) {
			return errors.New("A server could not confirm its identity for this session")
		}
		if _, ok := peers[h.Body.Key]; ok {
			return errors.New("The same server appears more than once")
		}
		if h.Body.Key != f.self.Body.Key && !trusted[string(key)] {
			return fmt.Errorf("Public key %s is not recognised by this server; its administrator must register it in dsvert.trusted and start a new login", h.Body.Key)
		}
		if !validPrivacyLevel(h.Body.PrivacyLevel) {
			return fmt.Errorf("Public key %s has an invalid or missing signed datashield.privacyControlLevel; update and configure that server before starting a fresh alignment", h.Body.Key)
		}
		// The named modes are not a total order (banana and avocado allow
		// different operations). Mutual admission requires aligned modes.
		if h.Body.PrivacyLevel != f.self.Body.PrivacyLevel {
			return fmt.Errorf("Public key %s uses datashield.privacyControlLevel %q; this server requires %q. Ask the administrators to align privacy levels and start a fresh alignment", h.Body.Key, h.Body.PrivacyLevel, f.self.Body.PrivacyLevel)
		}
		if h.Body.Key != f.self.Body.Key {
			if _, err := os.Lstat(incidentPath(f, h.Body.Key)); err == nil {
				return errors.New("This server pair is locked after a consistency incident; its administrator must clear it")
			} else if !os.IsNotExist(err) {
				return errors.New("Cannot inspect the server-pair incident record")
			}
		}
		peers[h.Body.Key] = h
	}
	if !bytes.Equal(canonical(peers[f.self.Body.Key]), canonical(f.self)) {
		return errors.New("This server's current hello is missing or changed")
	}
	seen := map[string]bool{}
	for i := range plan.Members {
		m := &plan.Members[i]
		key, err := publicBytes(m.Key)
		if err != nil {
			return err
		}
		m.Key = publicText(key)
		h, ok := peers[m.Key]
		if !ok || seen[m.Key] || m.Data != h.Body.Data || m.ID != h.Body.ID {
			return errors.New("The alignment plan does not match the servers' hellos")
		}
		seen[m.Key] = true
	}
	sort.Slice(plan.Members, func(i, j int) bool { return plan.Members[i].Key < plan.Members[j].Key })
	ordered := make([]hello, 0, len(peers))
	for _, m := range plan.Members {
		ordered = append(ordered, peers[m.Key])
	}
	hash := sha256.Sum256(append([]byte("dsVert federation v2\x00"), canonical(struct {
		Hellos []hello
		Plan   alignmentPlan
	}{ordered, plan})...))
	f.context = hash[:]
	f.peers = peers
	f.plan = plan
	return nil
}
func (f *federation) aead(sender, recipient, step string, number uint64) (cipher.AEAD, []byte, error) {
	other := sender
	if sender == f.self.Body.Key {
		other = recipient
	}
	h, ok := f.peers[other]
	if !ok || len(f.context) == 0 {
		return nil, nil, errors.New("Message names an unrecognised server")
	}
	pk, err := ecdh.X25519().NewPublicKey(h.Body.Temp)
	if err != nil {
		return nil, nil, errors.New("Invalid session public key")
	}
	shared, err := f.secret.ECDH(pk)
	if err != nil {
		return nil, nil, errors.New("Invalid session public key")
	}
	defer clear(shared)
	ad := canonical(struct {
		Domain                  string
		Context                 []byte
		Sender, Recipient, Step string
		Number                  uint64
	}{"dsVert message v2", f.context, sender, recipient, step, number})
	key := make([]byte, 32)
	if _, err = io.ReadFull(hkdf.New(sha256.New, shared, f.context, ad), key); err != nil {
		return nil, nil, errors.New("Cannot derive message key")
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	a, err := cipher.NewGCM(block)
	return a, ad, err
}
func (f *federation) seal(to, step string, data []byte) (string, error) {
	k := to + "/" + step
	n := f.sent[k]
	a, ad, err := f.aead(f.self.Body.Key, to, step, n)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return "", errors.New("Secure randomness is unavailable")
	}
	p := packet{f.self.Body.Key, to, step, n, nonce, a.Seal(nil, nonce, data, ad)}
	f.sent[k]++
	return token(p), nil
}
func (f *federation) open(from, step, encoded string) ([]byte, error) {
	var p packet
	if err := untoken(encoded, &p); err != nil {
		return nil, err
	}
	k := from + "/" + step
	if p.Sender != from || p.Recipient != f.self.Body.Key || p.Step != step || p.Number != f.received[k] {
		return nil, errors.New("Message does not belong to the expected server, step or number")
	}
	a, ad, err := f.aead(from, p.Recipient, step, p.Number)
	if err != nil {
		return nil, err
	}
	if len(p.Nonce) != a.NonceSize() {
		return nil, errors.New("Invalid message nonce")
	}
	plain, err := a.Open(nil, p.Nonce, p.Data, ad)
	if err != nil {
		return nil, errors.New("Servers received different session hellos or plans, or a message was changed; start a fresh alignment")
	}
	f.received[k]++
	return plain, nil
}
func (f *federation) keys() []string {
	out := make([]string, 0, len(f.plan.Members))
	for _, m := range f.plan.Members {
		out = append(out, m.Key)
	}
	return out
}

func handleFederation() {
	if !commandSessionActive || sessionTrust == nil {
		mpcFatalError("Start a service session before matching servers")
	}
	var in struct {
		Action, Root, Session, Data, ID, Plan string
		PrivacyLevel                          string
		Hellos                                []string
		Messages                              map[string]string
	}
	mpcReadInput(&in)
	f := federations[in.Session]
	var out interface{}
	switch in.Action {
	case "hello":
		if f != nil {
			mpcFatalError("Start a fresh alignment to obtain a new session key")
		}
		var err error
		f, err = newFederation(in.Root, in.Session, in.Data, in.ID, in.PrivacyLevel)
		if err != nil {
			mpcFatalError(err.Error())
		}
		federations[in.Session] = f
		out = map[string]interface{}{"hello": token(f.self), "key": f.self.Body.Key}
	case "bind":
		if f == nil {
			mpcFatalError("The alignment session was lost; start it again")
		}
		hs := make([]hello, len(in.Hellos))
		for i, s := range in.Hellos {
			if err := untoken(s, &hs[i]); err != nil {
				mpcFatalError(err.Error())
			}
		}
		var plan alignmentPlan
		if err := untoken(in.Plan, &plan); err != nil {
			mpcFatalError(err.Error())
		}
		if err := f.bind(hs, plan, sessionTrust); err != nil {
			mpcFatalError(err.Error())
		}
		messages := map[string]string{}
		for _, key := range f.keys() {
			if key == f.self.Body.Key {
				continue
			}
			p, err := f.seal(key, "confirm", []byte("ready"))
			if err != nil {
				mpcFatalError(err.Error())
			}
			messages[key] = p
		}
		out = map[string]interface{}{"messages": messages}
	case "confirm":
		if f == nil || len(f.context) == 0 || len(in.Messages) != len(f.peers)-1 {
			mpcFatalError("Every recognised server must confirm this session")
		}
		for _, key := range f.keys() {
			if key == f.self.Body.Key {
				continue
			}
			p, err := f.open(key, "confirm", in.Messages[key])
			if err != nil {
				mpcFatalError(err.Error())
			}
			if string(p) != "ready" {
				mpcFatalError("Invalid session confirmation")
			}
		}
		f.ready = true
		out = map[string]interface{}{"ready": true}
	case "close":
		if f := federations[in.Session]; f != nil {
			f.closeChainKeys()
		}
		delete(federations, in.Session)
		out = map[string]interface{}{"closed": true}
	default:
		mpcFatalError("Unknown federation step")
	}
	mpcWriteOutput(out)
}
