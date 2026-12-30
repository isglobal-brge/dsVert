package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"syscall"
	"time"

	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
)

// Every name is a server-resolved input expression in the committed model
// plan. The native entry point never accepts arbitrary target coefficients.
type crossTotal struct {
	Name    string
	Weights []string
}
type crossSpec struct {
	Name, Owner, Evaluator  string
	Alignment, Model, Stage string
	Rows                    int
	Fraction                int
	Inputs                  []string
	Totals                  []crossTotal
	Maximum                 string
	Direct                  bool
	Packing                 int
	Norm                    string
	Admission               bool
	Counts                  []string
	Root                    string
}
type crossAdmission struct {
	Rows, Columns, Subset, Tab int
	Eligible                   int
	Grant                      string
	GLM                        float64
	Variables                  map[string]bool
	BinaryCounts               [][2]int
}

var errCrossPending = errors.New("A previous cross-sum check is pending; wait for its completion or have an administrator review the interrupted check")

type crossSession struct {
	f              *federation
	spec           crossSpec
	digest         [32]byte
	peer, phase    string
	profile        xsum.Profile
	maximum, bound *big.Int
	owner          *xsum.Owner
	evaluator      *xsum.Evaluator
	batch          *xsum.Batch
	count          int
	left           *xsum.Parts
	plan           xsum.ReleasePlan
	keyCount       int
	keyParts       xsum.Keys
	norm           *big.Int
	norms          map[string]*big.Int
	admission      crossAdmission
	masks          []*big.Int
	masked         [][]uint64
	counts         []int
	decision       *crossDecision
	admitted       bool
}

func incidentPath(f *federation, peer string) string {
	keys := []string{f.self.Body.Key, peer}
	sort.Strings(keys)
	h := sha256.Sum256(canonical(keys))
	return filepath.Join(f.root, "cross-incident-"+hex.EncodeToString(h[:])+".json")
}

func (s *crossSession) pendingPath() string {
	return incidentPath(s.f, s.peer) + "." + hex.EncodeToString(s.digest[:]) + ".pending"
}

func newCrossSession(f *federation, p crossSpec, a crossAdmission) (*crossSession, error) {
	if f == nil || !f.ready || len(f.peers) < 2 {
		return nil, errors.New("Confirm the federation before computing cross sums")
	}
	if (f.self.Body.Key != p.Owner && f.self.Body.Key != p.Evaluator) || p.Owner == p.Evaluator || p.Owner == "" || p.Evaluator == "" || f.peers[p.Owner].Body.Key == "" || f.peers[p.Evaluator].Body.Key == "" {
		return nil, errors.New("Cross-sum roles do not match the federation")
	}
	eligible := p.Rows
	if p.Stage == "joint-admitted" {
		eligible = a.Eligible
		grant := crossJobs[a.Grant]
		if grant == nil || !grant.session.admitted || grant.session.f != f || grant.session.spec.Root != p.Root ||
			grant.session.spec.Alignment != p.Alignment || grant.session.spec.Rows != p.Rows ||
			len(grant.session.counts) == 0 || grant.session.counts[0] != eligible ||
			grant.session.decision.Columns != fmt.Sprintf("%020d", a.Columns) {
			return nil, errors.New("Joint model work requires both owners' completed admission")
		}
	}
	if p.Name == "" || p.Fraction < 0 || p.Rows != a.Rows || p.Rows < 1 || a.Subset < 1 || a.Tab < 0 || math.IsNaN(a.GLM) || a.GLM <= 0 || a.GLM >= 1 || a.Columns < 1 {
		return nil, errors.New("Cross-sum request does not meet the local subset or model disclosure rules")
	}
	if !p.Admission && (eligible < a.Subset || eligible > p.Rows || float64(a.Columns) > a.GLM*float64(eligible)) {
		return nil, errors.New("Cross-sum request does not meet the local subset or model disclosure rules")
	}
	if p.Admission {
		if err := validateAdmissionSpec(p); err != nil {
			return nil, err
		}
	} else if len(p.Counts) > 0 {
		return nil, errors.New("Unexpected admission count labels")
	}
	for _, c := range a.BinaryCounts {
		if c[0] < a.Tab || c[1] < a.Tab {
			return nil, errors.New("A model column does not meet nfilter.tab")
		}
	}
	if p.Packing < 0 || p.Packing > 8192 || (p.Packing > 0 && (p.Packing&(p.Packing-1) != 0 || p.Admission || (p.Packing > 1 && !p.Direct))) {
		return nil, errors.New("Invalid coefficient packing layout")
	}
	if len(p.Inputs) == 0 || len(p.Totals) == 0 || len(p.Totals) >= 8192 {
		return nil, errors.New("Invalid cross-sum output tile")
	}
	seen := map[string]bool{}
	for _, input := range p.Inputs {
		if input == "" || seen[input] || (f.self.Body.Key == p.Owner && !a.Variables[input]) {
			return nil, errors.New("An input is outside the authorized model")
		}
		seen[input] = true
	}
	seen = map[string]bool{}
	for _, out := range p.Totals {
		if out.Name == "" || seen[out.Name] || len(out.Weights) != len(p.Inputs) {
			return nil, errors.New("Invalid planned total")
		}
		seen[out.Name] = true
		for _, w := range out.Weights {
			if w != "" && f.self.Body.Key == p.Evaluator && !a.Variables[w] {
				return nil, errors.New("A multiplier is outside the authorized model")
			}
		}
	}
	maximum, ok := new(big.Int).SetString(p.Maximum, 10)
	if !ok || maximum.Sign() < 0 || maximum.String() != p.Maximum {
		return nil, errors.New("Invalid cross-sum integer bound")
	}
	bound := new(big.Int).Mul(maximum, maximum)
	bound.Mul(bound, big.NewInt(int64(p.Rows))).Mul(bound, big.NewInt(int64(len(p.Inputs))))
	var norm *big.Int
	if p.Norm != "" {
		var valid bool
		norm, valid = new(big.Int).SetString(p.Norm, 10)
		if !valid || norm.Sign() <= 0 || norm.String() != p.Norm {
			return nil, errors.New("Invalid vector norm bound")
		}
		terms := 1
		for _, out := range p.Totals {
			count := 0
			for _, w := range out.Weights {
				if w != "" {
					count++
				}
			}
			terms = max(terms, count)
		}
		bound.Mul(norm, big.NewInt(int64(terms)))
	}
	uploads := len(p.Inputs) * ((p.Rows-1)/8192 + 1)
	if p.Packing > 0 {
		uploads = (p.Rows*len(p.Inputs)-1)/(8192/p.Packing) + 1
	}
	if p.Admission {
		uploads += 2
	}
	layout := xsum.Layout{Uploads: uploads, Targets: len(p.Totals) + 1, Direct: p.Direct}
	if p.Packing > 1 {
		layout.Packing = p.Packing
	}
	profile, err := xsum.NewProfile(bound, layout)
	if err != nil {
		return nil, err
	}
	peer := p.Owner
	if peer == f.self.Body.Key {
		peer = p.Evaluator
	}
	if _, err = os.Lstat(incidentPath(f, peer)); err == nil {
		return nil, errors.New("This server pair is locked after a consistency incident; an administrator must clear it")
	} else if !os.IsNotExist(err) {
		return nil, errors.New("Cannot check the server-pair incident record")
	}
	if pending, err := filepath.Glob(incidentPath(f, peer) + ".*.pending"); err != nil || len(pending) > 0 {
		return nil, errCrossPending
	}
	digest := crossPlanDigest(f.context, p, profile)
	s := &crossSession{f: f, spec: p, digest: digest, peer: peer, phase: "agreement", profile: profile, maximum: maximum, bound: bound, norm: norm, norms: map[string]*big.Int{}, admission: a}
	s.plan, err = s.releasePlan()
	if err != nil {
		return nil, err
	}
	return s, nil
}

func crossPlanDigest(context []byte, spec crossSpec, profile xsum.Profile) [32]byte {
	type parameters struct {
		N        int
		Q, P     []uint64
		T        uint64
		Standard map[string]interface{}
	}
	lanes := make([]parameters, len(profile.Params))
	for i, p := range profile.Params {
		lanes[i] = parameters{p.N(), p.Q(), p.P(), p.PlaintextModulus(), xsum.StandardRecord(p)}
	}
	plan := struct {
		Spec       crossSpec
		Parameters []parameters
	}{spec, lanes}
	return sha256.Sum256(append(append([]byte("dsVert cross plan v2\x00"), context...), canonical(plan)...))
}

func (s *crossSession) step(name string) string {
	return "cross/" + hex.EncodeToString(s.digest[:]) + "/" + name
}
func (s *crossSession) seal(step string, value interface{}) (string, error) {
	if err := s.checkIncident(); err != nil {
		return "", err
	}
	data, binary := crossBinary(value)
	if !binary {
		data = canonical(value)
	}
	return s.f.seal(s.peer, s.step(step), data)
}
func (s *crossSession) checkIncident() error {
	if _, err := os.Lstat(incidentPath(s.f, s.peer)); err == nil {
		return errors.New("This server pair is locked after a consistency incident")
	} else if !os.IsNotExist(err) {
		return errors.New("Cannot inspect the server-pair incident record")
	}
	return nil
}
func (s *crossSession) open(step, message string, value interface{}) error {
	if err := s.checkIncident(); err != nil {
		return err
	}
	b, err := s.f.open(s.peer, s.step(step), message)
	if err != nil {
		return err
	}
	if binary, err := readCrossBinary(b, value); binary {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err = d.Decode(value); err != nil {
		return errors.New("Invalid authenticated cross-sum message")
	}
	if d.Decode(new(interface{})) != io.EOF {
		return errors.New("Trailing data in authenticated cross-sum message")
	}
	return nil
}
func (s *crossSession) agreement() (string, error) { return s.seal("agreement", s.digest) }
func (s *crossSession) confirm(message string) error {
	if s.phase != "agreement" {
		return errors.New("Unexpected cross-sum agreement")
	}
	var digest [32]byte
	if err := s.open("agreement", message, &digest); err != nil {
		return err
	}
	if digest != s.digest {
		return errors.New("Servers received different computation plans")
	}
	s.phase = "keys"
	return nil
}
func (s *crossSession) keys() (string, error) {
	if s.phase != "keys" || s.f.self.Body.Key != s.spec.Owner {
		return "", errors.New("Unexpected cross-sum key request")
	}
	o, err := xsum.NewOwner(s.profile, s.digest, s.spec.Owner)
	if err != nil {
		return "", err
	}
	s.owner = o
	keys, err := o.Keys(!s.spec.Direct)
	if err != nil {
		s.close()
		return "", err
	}
	message, err := s.seal("keys", keys)
	if err == nil {
		s.phase = "inputs"
	}
	return message, err
}
func (s *crossSession) acceptKeys(message string) error {
	if s.phase != "keys" || s.f.self.Body.Key != s.spec.Evaluator {
		return errors.New("Unexpected cross-sum keys")
	}
	var keys xsum.Keys
	if err := s.open("keys", message, &keys); err != nil {
		return err
	}
	e, err := xsum.NewEvaluator(s.profile, s.digest, s.spec.Owner, keys)
	if err != nil {
		return err
	}
	s.evaluator = e
	s.batch, err = e.BeginPacked(len(s.spec.Totals), max(1, s.spec.Packing))
	if err == nil {
		s.phase = "inputs"
	}
	return err
}
func (s *crossSession) blocks() int { return (s.spec.Rows-1)/s.profile.Params[0].N() + 1 }
func (s *crossSession) uploads() int {
	n := len(s.spec.Inputs) * s.blocks()
	if s.spec.Packing > 0 {
		n = (s.spec.Rows*len(s.spec.Inputs)-1)/(8192/s.spec.Packing) + 1
	}
	if s.spec.Admission {
		n += 2
	}
	return n
}
func (s *crossSession) expectedLength() int {
	block := s.count % s.blocks()
	remaining := s.spec.Rows - block*s.profile.Params[0].N()
	return min(remaining, s.profile.Params[0].N())
}
func (s *crossSession) checkValues(values []*big.Int, label string) error {
	if len(values) != s.expectedLength() {
		return errors.New("Local vector does not match the planned aligned rows")
	}
	for _, v := range values {
		if v == nil || new(big.Int).Abs(new(big.Int).Set(v)).Cmp(s.maximum) > 0 {
			return errors.New("Local vector exceeds the committed integer bound")
		}
		if s.spec.Admission && v.Sign() < 0 {
			return errors.New("Eligibility must be zero or one")
		}
	}
	if s.norm != nil {
		total := s.norms[label]
		if total == nil {
			total = new(big.Int)
		}
		for _, v := range values {
			total.Add(total, new(big.Int).Mul(v, v))
		}
		if total.Cmp(s.norm) > 0 {
			return errors.New("Local vector exceeds the committed squared-norm bound")
		}
		s.norms[label] = total
		if s.count%s.blocks() == s.blocks()-1 {
			delete(s.norms, label)
		}
	}
	return nil
}
func (s *crossSession) upload(values []*big.Int) (string, error) {
	if s.phase != "inputs" || s.owner == nil || s.count >= s.uploads() {
		return "", errors.New("Unexpected cross-sum upload")
	}
	if s.spec.Packing > 0 {
		return s.uploadPacked(values)
	}
	unit := s.count >= len(s.spec.Inputs)*s.blocks()
	if unit {
		if len(values) != 0 {
			return "", errors.New("Admission units are native-only")
		}
		values = []*big.Int{big.NewInt(1)}
	} else if err := s.checkValues(values, "input"); err != nil {
		return "", err
	}
	var u xsum.Upload
	var err error
	tag := s.spec.Admission && ((!unit && (s.count/s.blocks())%2 == 1) || (unit && s.count == s.uploads()-1))
	if tag {
		u, err = s.owner.EncryptAdmission(uint64(s.count), values)
	} else {
		u, err = s.owner.Encrypt(uint64(s.count), values)
	}
	if err != nil {
		return "", err
	}
	message, err := s.seal("input", u)
	if err == nil {
		s.count++
	}
	return message, err
}
func (s *crossSession) add(message string, weights map[string][]*big.Int) error {
	if s.phase != "inputs" || s.batch == nil || s.count >= s.uploads() {
		return errors.New("Unexpected cross-sum input")
	}
	var u xsum.Upload
	if err := s.open("input", message, &u); err != nil {
		return err
	}
	if u.ID != uint64(s.count) {
		return errors.New("Upload does not match the planned input sequence")
	}
	if s.spec.Packing > 0 {
		return s.addPacked(u, weights)
	}
	if s.count >= len(s.spec.Inputs)*s.blocks() {
		return s.addAdmissionUnit(u)
	}
	input := s.count / s.blocks()
	w := make([][]*big.Int, len(s.spec.Totals))
	checked := map[string]bool{}
	for i, out := range s.spec.Totals {
		name := out.Weights[input]
		if name == "" {
			// The core's empty multiplier is zero; its full probe still runs.
			continue
		} else {
			w[i] = weights[name]
			if !checked[name] {
				if err := s.checkValues(w[i], name); err != nil {
					return err
				}
				checked[name] = true
			}
		}
	}
	if err := s.batch.Add(u, w); err != nil {
		return err
	}
	s.count++
	return nil
}
func (s *crossSession) releasePlan() (xsum.ReleasePlan, error) {
	p := xsum.ReleasePlan{Targets: make([]int, len(s.spec.Totals)+1), Direct: s.spec.Direct}
	if s.spec.Packing > 1 {
		p.Packing = s.spec.Packing
	}
	for i := range p.Targets {
		p.Targets[i] = i
	}
	for _, par := range s.profile.Params {
		radius, err := xsum.NoiseRadius(par, p.Layout(s.uploads()))
		if err != nil {
			return p, err
		}
		p.Radius = append(p.Radius, radius)
		p.Scale = append(p.Scale, par.DefaultScale().Uint64())
	}
	return p, nil
}
func (s *crossSession) finish() (string, xsum.Parts, error) {
	if s.phase != "inputs" || s.batch == nil || s.count != s.uploads() {
		return "", xsum.Parts{}, errors.New("Cross-sum upload batch is incomplete")
	}
	request, left, plan, err := s.batch.Finish()
	if err != nil {
		return "", xsum.Parts{}, err
	}
	derived, err := s.releasePlan()
	if err != nil {
		return "", xsum.Parts{}, err
	}
	if !bytes.Equal(canonical(plan), canonical(derived)) {
		return "", xsum.Parts{}, errors.New("Reply metadata does not match the committed plan")
	}
	// Arithmetic is finished. Keep the authenticated release/incident state,
	// but release evaluator buffers before allocating the serialized response.
	s.batch = nil
	// Admission retains this role state through its subsequent mask/count phases.
	if !s.spec.Admission {
		s.evaluator = nil
	}
	compactCrossHeap()
	message, err := s.seal("share", request)
	if err != nil {
		return "", xsum.Parts{}, err
	}
	s.plan = plan
	if err = s.record("verification pending"); err != nil {
		return "", xsum.Parts{}, err
	}
	s.phase = "check"
	return message, left, nil
}
func (s *crossSession) share(message string) (xsum.Parts, []uint64, error) {
	if s.phase != "inputs" || s.owner == nil || s.count != s.uploads() {
		return xsum.Parts{}, nil, errors.New("Cross-sum upload batch is incomplete")
	}
	// This authentication must precede any polynomial multiplication by s_K.
	var request xsum.Request
	if err := s.open("share", message, &request); err != nil {
		return xsum.Parts{}, nil, err
	}
	plan, err := s.releasePlan()
	if err != nil {
		return xsum.Parts{}, nil, err
	}
	parts, alpha, err := s.owner.Share(request, plan)
	if err != nil {
		return xsum.Parts{}, nil, err
	}
	s.plan = plan
	if err = s.record("verification pending"); err != nil {
		return xsum.Parts{}, nil, err
	}
	s.phase = "check"
	return parts, alpha, nil
}
func (s *crossSession) incident() error {
	s.close()
	return s.record("cross-sum consistency check failed")
}
func (s *crossSession) record(reason string) error {
	record := struct{ Time, Peer, Plan, Reason string }{time.Now().UTC().Format(time.RFC3339), s.peer, hex.EncodeToString(s.digest[:]), "cross-sum consistency check failed"}
	record.Reason = reason
	// The lock is created before either share leaves the worker. A lost client
	// cannot silently reset an unfinished consistency check by reconnecting.
	path := incidentPath(s.f, s.peer)
	if reason == "verification pending" {
		path = s.pendingPath()
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if os.IsExist(err) {
		return s.audit(record)
	}
	if err != nil {
		return errors.New("Cannot persist the cross-sum incident; keep this service offline")
	}
	if err = json.NewEncoder(f).Encode(record); err != nil {
		f.Close()
		return err
	}
	err = f.Sync()
	f.Close()
	if err != nil {
		return err
	}
	d, err := os.Open(s.f.root)
	if err != nil {
		return err
	}
	err = d.Sync()
	d.Close()
	if err != nil {
		return err
	}
	return s.audit(record)
}
func (s *crossSession) audit(record interface{}) error {
	f, err := os.OpenFile(filepath.Join(s.f.root, "cross-incidents.jsonl"), os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return errors.New("Cannot write the cross-sum incident log")
	}
	defer f.Close()
	if err = json.NewEncoder(f).Encode(record); err != nil {
		return err
	}
	return f.Sync()
}
func (s *crossSession) checked(valid bool) (string, error) {
	if s.phase != "check" {
		return "", errors.New("Unexpected cross-sum verification")
	}
	if !valid {
		if err := s.incident(); err != nil {
			return "", err
		}
		return "", errors.New("Cross-sum verification failed; this server pair is locked")
	}
	message, err := s.seal("verified", true)
	if err == nil {
		s.phase = "verified"
	}
	return message, err
}
func (s *crossSession) acknowledge(message string) error {
	if s.phase != "verified" {
		return errors.New("Both owners must acknowledge completed verification")
	}
	var valid bool
	if err := s.open("verified", message, &valid); err != nil {
		return err
	}
	if !valid {
		if err := s.incident(); err != nil {
			return err
		}
		return errors.New("The peer reported a failed cross-sum check")
	}
	if s.spec.Admission {
		s.phase = "admission"
		return nil
	}
	return s.complete()
}

func (s *crossSession) complete() error {
	if err := os.Remove(s.pendingPath()); err != nil {
		return errors.New("Cannot clear the completed cross-sum pending record")
	}
	d, err := os.Open(s.f.root)
	if err != nil {
		return err
	}
	err = d.Sync()
	d.Close()
	if err != nil {
		return err
	}
	s.close()
	return nil
}

// Local administrator operation, deliberately absent from the worker dispatch
// and DataSHIELD method registry. The reason is retained in the append-only log.
func clearCrossIncident(root, peer, reason string) error {
	if strings.TrimSpace(reason) == "" || len(reason) > 2000 {
		return errors.New("Supply a short administrative incident-clearance reason")
	}
	key, _, err := serviceKey(root)
	if err != nil {
		return err
	}
	defer clear(key)
	pk, err := publicBytes(peer)
	if err != nil {
		return err
	}
	f := &federation{root: root, self: hello{Body: helloBody{Key: publicText(key[32:])}}}
	peer = publicText(pk)
	path := incidentPath(f, peer)
	paths, err := filepath.Glob(path + ".*.pending")
	if err != nil {
		return err
	}
	if _, err = os.Lstat(path); err == nil {
		paths = append(paths, path)
	} else if !os.IsNotExist(err) {
		return err
	}
	if len(paths) == 0 {
		return errors.New("No incident or interrupted check exists for this server pair")
	}
	for _, p := range paths {
		if _, err = privateStat(p, false); err != nil {
			return err
		}
	}
	s := &crossSession{f: f, peer: peer}
	if err = s.audit(struct{ Time, Peer, Reason string }{time.Now().UTC().Format(time.RFC3339), peer, "administrator cleared: " + reason}); err != nil {
		return err
	}
	for _, p := range paths {
		if err = os.Remove(p); err != nil {
			return err
		}
	}
	d, err := os.Open(root)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func (s *crossSession) close() {
	if s.phase == "closed" {
		return
	}
	if s.owner != nil {
		s.owner.Close()
	}
	s.owner = nil
	s.evaluator = nil
	s.batch = nil
	s.left = nil
	for _, r := range s.masks {
		clear(r.Bits())
		r.SetInt64(0)
	}
	s.masks = nil
	for _, r := range s.masked {
		clear(r)
	}
	s.masked = nil
	// Admission decisions retain only their counts and model metadata. Closed
	// statistical jobs need neither parameter tables nor incoming public keys.
	s.profile = xsum.Profile{}
	s.keyParts = nil
	s.maximum, s.bound, s.norm = nil, nil, nil
	s.norms = nil
	s.plan = xsum.ReleasePlan{}
	s.phase = "closed"
	compactCrossHeap()
}

func compactCrossHeap() {
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	if memory.HeapInuse >= 128<<20 {
		debug.FreeOSMemory()
	}
}
