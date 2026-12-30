package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"sort"
	"strconv"
)

type alignment struct {
	ids         []string
	eligible    []int
	fingerprint []byte
	minimum     int
	scalar      []byte
	permutation []int
	tokens      []byte
	rows        []int
	id          string
	verified    bool
	psi         *psiSession
}

// Persist only deterministic row metadata. No PSI scalar, transport secret,
// peer message key, random mask, or preprocessing state is in a saved part.
type savedAlignment struct {
	Version     int      `json:"version"`
	Owner       string   `json:"owner"`
	Members     []member `json:"members"`
	Alignment   string   `json:"alignment"`
	Fingerprint []byte   `json:"fingerprint"`
	Rows        []int    `json:"rows"`
}
type alignmentReceipt struct {
	Alignment string
	Count     int
	Valid     bool
}

func (f *federation) ticketCipher() (cipher.AEAD, error) {
	key, _, err := serviceKey(f.root)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	mac := hmac.New(sha256.New, key.Seed())
	mac.Write([]byte("dsVert saved row order v2"))
	derived := mac.Sum(nil)
	defer clear(derived)
	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
func (f *federation) savedMembers() []member {
	m := append([]member(nil), f.plan.Members...)
	for i := range m {
		m[i].Connection = ""
	}
	return m
}
func (f *federation) ticket() (string, error) {
	m := f.match
	if m == nil || !m.verified {
		return "", errors.New("Every server must confirm the same alignment first")
	}
	s := savedAlignment{2, f.self.Body.Key, f.savedMembers(), m.id, m.fingerprint, m.rows}
	a, err := f.ticketCipher()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return "", errors.New("Secure randomness is unavailable")
	}
	return token(struct{ Nonce, Data []byte }{nonce, a.Seal(nil, nonce, canonical(s), []byte("dsVert saved alignment v2"))}), nil
}
func (f *federation) restore(ticket string) bool {
	var box struct{ Nonce, Data []byte }
	if untoken(ticket, &box) != nil {
		return false
	}
	a, err := f.ticketCipher()
	if err != nil || len(box.Nonce) != a.NonceSize() {
		return false
	}
	b, err := a.Open(nil, box.Nonce, box.Data, []byte("dsVert saved alignment v2"))
	if err != nil {
		return false
	}
	defer clear(b)
	var saved savedAlignment
	if jsonDecode(b, &saved) != nil || saved.Version != 2 || saved.Owner != f.self.Body.Key || !bytes.Equal(canonical(saved.Members), canonical(f.savedMembers())) || !bytes.Equal(saved.Fingerprint, f.match.fingerprint) || len(saved.Rows) < f.match.minimum || saved.Alignment == "" {
		return false
	}
	seen := map[int]bool{}
	for _, row := range saved.Rows {
		if row < 1 || row > len(f.match.ids) || seen[row] {
			return false
		}
		seen[row] = true
	}
	f.match.rows = saved.Rows
	f.match.id = saved.Alignment
	return true
}
func jsonDecode(b []byte, v interface{}) error { return json.Unmarshal(b, v) }

func (f *federation) receipt(step string, valid bool) (map[string]string, error) {
	m := f.match
	r := alignmentReceipt{m.id, len(m.rows), valid}
	out := map[string]string{}
	for _, key := range f.keys() {
		if key == f.self.Body.Key {
			continue
		}
		p, err := f.seal(key, step, canonical(r))
		if err != nil {
			return nil, err
		}
		out[key] = p
	}
	return out, nil
}
func (f *federation) acknowledge(step string, messages map[string]string) (bool, error) {
	m := f.match
	valid := m.id != "" && len(m.rows) >= m.minimum && len(messages) == len(f.peers)-1
	for _, key := range f.keys() {
		if key == f.self.Body.Key {
			continue
		}
		b, err := f.open(key, step, messages[key])
		if err != nil {
			return false, err
		}
		var r alignmentReceipt
		if jsonDecode(b, &r) != nil {
			return false, errors.New("Invalid alignment confirmation")
		}
		valid = valid && r.Valid && r.Alignment == m.id && r.Count == len(m.rows)
	}
	m.verified = valid
	return valid, nil
}
func maskPoints(points, scalar []byte) ([]byte, error) {
	if len(points)%33 != 0 {
		return nil, errors.New("Invalid matching message")
	}
	out := make([]byte, len(points))
	for i := 0; i < len(points); i += 33 {
		x, y := elliptic.UnmarshalCompressed(p256Curve, points[i:i+33])
		if x == nil {
			return nil, errors.New("Invalid matching point")
		}
		x, y = p256Curve.ScalarMult(x, y, scalar)
		copy(out[i:], elliptic.MarshalCompressed(p256Curve, x, y))
	}
	return out, nil
}
func (f *federation) position(key string) int {
	for i, k := range f.keys() {
		if k == key {
			return i
		}
	}
	return -1
}
func (f *federation) mask() (string, error) {
	m := f.match
	if m == nil || m.scalar != nil || m.tokens != nil || m.psi != nil {
		return "", errors.New("Matching has already started in this session")
	}
	// With three or more owners the collector would see pairwise overlaps;
	// those federations match people with PSImple (psimple.go).
	if len(f.keys()) != 2 {
		return "", errors.New("Three or more owners match people with the multi-owner protocol")
	}
	s, err := generateScalar()
	if err != nil {
		return "", errors.New("Secure randomness is unavailable")
	}
	m.scalar = s.FillBytes(make([]byte, 32))
	m.permutation = append([]int(nil), m.eligible...)
	for i := len(m.permutation) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", errors.New("Secure randomness is unavailable")
		}
		m.permutation[i], m.permutation[int(j.Int64())] = m.permutation[int(j.Int64())], m.permutation[i]
	}
	points := make([]byte, 33*len(m.permutation))
	for i, row := range m.permutation {
		point, err := maskP256PointBytes(psiEncodeComponents("dsVert people v2", hex.EncodeToString(f.context), m.ids[row-1]), m.scalar)
		if err != nil {
			return "", err
		}
		copy(points[33*i:], point)
	}
	keys := f.keys()
	to := keys[(f.position(f.self.Body.Key)+1)%len(keys)]
	return f.seal(to, "mask/"+f.self.Body.Key+"/1", points)
}
func (f *federation) forward(owner string, hop int, message string) (string, error) {
	keys := f.keys()
	p := f.position(owner)
	me := f.position(f.self.Body.Key)
	if f.match == nil || len(f.match.scalar) != 32 || p < 0 || hop < 1 || hop >= len(keys) || me != (p+hop)%len(keys) {
		return "", errors.New("Unexpected matching step")
	}
	from := keys[(me+len(keys)-1)%len(keys)]
	points, err := f.open(from, "mask/"+owner+"/"+strconv.Itoa(hop), message)
	if err != nil {
		return "", err
	}
	points, err = maskPoints(points, f.match.scalar)
	if err != nil {
		return "", err
	}
	return f.seal(keys[(me+1)%len(keys)], "mask/"+owner+"/"+strconv.Itoa(hop+1), points)
}
func (f *federation) finish(message string) (string, error) {
	keys := f.keys()
	me := f.position(f.self.Body.Key)
	m := f.match
	if m == nil || m.tokens != nil {
		return "", errors.New("Unexpected matching result")
	}
	points, err := f.open(keys[(me+len(keys)-1)%len(keys)], "mask/"+f.self.Body.Key+"/"+strconv.Itoa(len(keys)), message)
	if err != nil {
		return "", err
	}
	if len(points) != 33*len(m.permutation) {
		return "", errors.New("Matching row count changed")
	}
	m.tokens = points
	clear(m.scalar)
	m.scalar = nil
	m.ids = nil
	if me == 0 {
		return "", nil
	}
	return f.seal(keys[0], "set", points)
}
func (f *federation) selectRows(common []byte) error {
	m := f.match
	if len(common)%33 != 0 || len(common)/33 < m.minimum {
		return errors.New("Too few people are in common for nfilter.subset")
	}
	index := map[string]int{}
	for i := 0; i < len(m.tokens); i += 33 {
		index[string(m.tokens[i:i+33])] = m.permutation[i/33]
	}
	rows := make([]int, 0, len(common)/33)
	seen := map[string]bool{}
	for i := 0; i < len(common); i += 33 {
		k := string(common[i : i+33])
		row, ok := index[k]
		if !ok || seen[k] {
			return errors.New("The common people do not match this server's table")
		}
		rows = append(rows, row)
		seen[k] = true
	}
	d := sha256.New()
	d.Write([]byte("dsVert alignment v2"))
	d.Write(f.context)
	d.Write(common)
	m.id = hex.EncodeToString(d.Sum(nil))
	m.rows = rows
	clear(m.tokens)
	m.tokens = nil
	m.permutation = nil
	m.eligible = nil
	return nil
}
func (f *federation) collect(messages map[string]string) (map[string]string, error) {
	keys := f.keys()
	if f.position(f.self.Body.Key) != 0 || len(messages) != len(keys)-1 {
		return nil, errors.New("Unexpected matching collector")
	}
	common := map[string]bool{}
	points := f.match.tokens
	for i := 0; i < len(points); i += 33 {
		common[string(points[i:i+33])] = true
	}
	for _, key := range keys[1:] {
		b, err := f.open(key, "set", messages[key])
		if err != nil {
			return nil, err
		}
		if len(b)%33 != 0 {
			return nil, errors.New("Invalid matching set")
		}
		next := map[string]bool{}
		for i := 0; i < len(b); i += 33 {
			s := string(b[i : i+33])
			if common[s] {
				next[s] = true
			}
		}
		common = next
	}
	ordered := make([]string, 0, len(common))
	for k := range common {
		ordered = append(ordered, k)
	}
	sort.Strings(ordered)
	joined := make([]byte, 0, 33*len(ordered))
	for _, k := range ordered {
		joined = append(joined, []byte(k)...)
	}
	if err := f.selectRows(joined); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, key := range keys[1:] {
		p, err := f.seal(key, "intersection", joined)
		if err != nil {
			return nil, err
		}
		out[key] = p
	}
	return out, nil
}

// Three or more owners: start PSImple, then relay its packets until every
// owner holds the common set (psimple.go).
func (f *federation) psiStart() error {
	m := f.match
	if m == nil || m.psi != nil || m.scalar != nil || m.tokens != nil || m.verified || m.ids == nil || len(f.keys()) < 3 {
		return errors.New("Unexpected people-matching step")
	}
	// A server whose saved part was valid matches again when another's was not.
	m.rows, m.id = nil, ""
	items := make([][]byte, len(m.eligible))
	for i, row := range m.eligible {
		items[i] = []byte(m.ids[row-1])
	}
	s, err := newPSISession(f, items)
	m.psi = s
	return err
}
func (f *federation) psiStep(packets []string, budget int) (interface{}, error) {
	m := f.match
	if m == nil || m.psi == nil {
		return nil, errors.New("Unexpected people-matching step")
	}
	if budget < 1<<16 || budget > 16<<20 {
		budget = 4 << 20
	}
	to, out, err := m.psi.relay(packets, budget)
	if err != nil {
		m.psi.close()
		m.psi = nil
		return nil, err
	}
	status := "running"
	if m.psi.finished && len(m.psi.queue) == 0 {
		order, id := m.psi.order()
		m.psi.close()
		m.psi = nil
		if len(order) < m.minimum {
			return nil, errors.New("Too few people are in common for nfilter.subset")
		}
		rows := make([]int, len(order))
		for i, item := range order {
			rows[i] = m.eligible[item]
		}
		m.rows, m.id = rows, id
		m.ids, m.eligible = nil, nil
		status = "done"
	}
	if to == nil {
		to, out = []string{}, []string{}
	}
	return map[string]interface{}{"to": to, "packets": out, "status": status}, nil
}

func handleAlignment() {
	var in struct {
		Action, Session, Message, Owner, Ticket, Step string
		IDs                                           []string
		Rows                                          []int
		Minimum, Hop, Budget                          int
		Messages                                      map[string]string
		Packets                                       []string
	}
	mpcReadInput(&in)
	f := federations[in.Session]
	if f == nil || !f.ready {
		mpcFatalError("Confirm every server before matching people")
	}
	var out interface{}
	var err error
	switch in.Action {
	case "prepare":
		if f.match != nil || in.Minimum < 1 || len(in.Rows) < in.Minimum {
			mpcFatalError("Too few eligible people for nfilter.subset")
		}
		fingerprint := sha256.Sum256(canonical(in.IDs))
		seen := map[string]bool{}
		for _, row := range in.Rows {
			if row < 1 || row > len(in.IDs) || seen[in.IDs[row-1]] {
				mpcFatalError("Identifier columns must contain unique, non-missing values for eligible people")
			}
			seen[in.IDs[row-1]] = true
		}
		f.match = &alignment{ids: in.IDs, eligible: in.Rows, fingerprint: fingerprint[:], minimum: in.Minimum}
		reused := in.Ticket != "" && f.restore(in.Ticket)
		messages, e := f.receipt("saved", reused)
		err = e
		out = map[string]interface{}{"reused": reused, "messages": messages}
	case "mask":
		var p string
		p, err = f.mask()
		out = map[string]interface{}{"message": p}
	case "forward":
		var p string
		p, err = f.forward(in.Owner, in.Hop, in.Message)
		out = map[string]interface{}{"message": p}
	case "finish":
		var p string
		p, err = f.finish(in.Message)
		out = map[string]interface{}{"message": p}
	case "collect":
		var p map[string]string
		p, err = f.collect(in.Messages)
		out = map[string]interface{}{"messages": p}
	case "multi":
		if err = f.psiStart(); err == nil {
			out, err = f.psiStep(nil, in.Budget)
		}
	case "relay":
		out, err = f.psiStep(in.Packets, in.Budget)
	case "select":
		var common []byte
		common, err = f.open(f.keys()[0], "intersection", in.Message)
		if err == nil {
			err = f.selectRows(common)
		}
		out = map[string]interface{}{"selected": err == nil}
	case "receipt":
		var p map[string]string
		p, err = f.receipt("aligned", true)
		out = map[string]interface{}{"messages": p}
	case "ack":
		if in.Step != "aligned" && in.Step != "saved" {
			mpcFatalError("Invalid alignment confirmation step")
		}
		var ok bool
		ok, err = f.acknowledge(in.Step, in.Messages)
		if !ok && in.Step == "aligned" && err == nil {
			err = errors.New("Servers did not confirm the same people")
		}
		out = map[string]interface{}{"valid": ok}
	case "ticket":
		var p string
		p, err = f.ticket()
		out = map[string]interface{}{"ticket": p, "n": len(f.match.rows)}
	case "rows":
		fingerprint := sha256.Sum256(canonical(in.IDs))
		if f.match == nil || !f.match.verified || !bytes.Equal(fingerprint[:], f.match.fingerprint) {
			mpcFatalError("The identifier column changed; match people again")
		}
		out = map[string]interface{}{"rows": f.match.rows, "alignment": f.match.id}
	default:
		mpcFatalError("Unknown people-matching step")
	}
	if err != nil {
		mpcFatalError(err.Error())
	}
	mpcWriteOutput(out)
}
