package main

import (
	"bytes"
	"crypto/rand"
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

	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
)

// A linear route is an authorized subgraph. An owner may occur again in the
// route, but its key part is added only on its first forward. Every route,
// local factor and final total is bound before any upload or secret use.
type chainSpec struct {
	Name, Alignment, Model string
	Route, Factors, Totals []string
	Rows, Fraction         int
	Maximum                string
	Row                    *rowGraph
	// Admission counts a multi-owner joint cohort; Root binds a model chain to
	// the admission that every owner of the plan completed.
	Admission *chainAdmissionSpec `json:",omitempty"`
	Root      string              `json:",omitempty"`
}

type chainSession struct {
	sentKeyLanes                      int
	sentPublicBytes, sentPackingBytes int
	partialKeys                       map[string]xsum.Keys
	partialCount                      map[string]int
	f                                 *federation
	releaseLabel                      string
	spec                              chainSpec
	digest                            [32]byte
	profile                           xsum.Profile
	maximum, bound                    *big.Int
	members                           []string
	own                               *xsum.Owner
	epoch                             *chainEpoch
	generations                       map[string]string
	peerHasKeys                       map[string]bool
	domains                           map[string]string
	keys                              map[string]*xsum.Evaluator
	agreement, keyReceived, acked     map[string]bool
	phase                             string
	block, stage                      int
	final, shared, left, pending      bool
	row                               *xsum.KeyedRow
	rowStage, rowBlock                int
	verifiedRow                       bool
	ownRequest                        *xsum.Request
	totals                            *xsum.ChainTotals
	sentRows                          int
	accumulated                       int
	adm                               *chainAdmissionState
}

func newChainSession(f *federation, spec chainSpec, a crossAdmission) (*chainSession, error) {
	// A private cohort is checked against its admitted size N, never the aligned rows.
	eligible := spec.Rows
	if spec.Root != "" {
		eligible = a.Eligible
	}
	if f == nil || !f.ready || len(spec.Route) < 2 || len(spec.Route) != len(spec.Factors) || spec.Name == "" || spec.Alignment == "" || spec.Model == "" || len(spec.Totals) == 0 || spec.Rows != a.Rows || eligible < a.Subset || eligible > spec.Rows || a.Subset < 1 || a.Columns < 1 || math.IsNaN(a.GLM) || math.IsInf(a.GLM, 0) || a.GLM <= 0 || a.GLM >= 1 || float64(a.Columns) > a.GLM*float64(eligible) {
		return nil, errors.New("Chain request does not meet the admitted model or disclosure rules")
	}
	for _, counts := range a.BinaryCounts {
		if counts[0] < a.Tab || counts[1] < a.Tab {
			return nil, errors.New("A model column does not meet nfilter.tab")
		}
	}
	members := []string{}
	seen := map[string]bool{}
	for i, key := range spec.Route {
		if (i > 0 && key == spec.Route[i-1]) || f.peers[key].Body.Key == "" || spec.Factors[i] == "" {
			return nil, errors.New("Chain route is outside the federation")
		}
		if key == f.self.Body.Key && !a.Variables[spec.Factors[i]] {
			return nil, errors.New("A chain factor is outside the authorized model")
		}
		if !seen[key] {
			members = append(members, key)
			seen[key] = true
		}
	}
	if !seen[f.self.Body.Key] || len(members) < 2 {
		return nil, errors.New("Chain does not include this owner")
	}
	if spec.Admission != nil {
		if err := validateChainAdmission(spec, members); err != nil {
			return nil, err
		}
	}
	if spec.Root != "" {
		grant := chainJobs[a.Grant]
		if spec.Admission != nil || spec.Row != nil || grant == nil || grant.session == nil || !grant.session.grants(f, spec, members, a) {
			return nil, errors.New("Joint model work requires every owner's completed admission")
		}
	}
	seen = map[string]bool{}
	for _, name := range spec.Totals {
		if name == "" || seen[name] || (spec.Route[len(spec.Route)-1] == f.self.Body.Key && !a.Variables[name]) {
			return nil, errors.New("A total is outside the authorized chain")
		}
		seen[name] = true
	}
	maximum, ok := new(big.Int).SetString(spec.Maximum, 10)
	if !ok || maximum.Sign() < 0 || maximum.String() != spec.Maximum || spec.Fraction < 0 {
		return nil, errors.New("Invalid chain integer representation")
	}
	if spec.Row != nil {
		if err := validateRowGraph(f, spec, a); err != nil {
			return nil, err
		}
	}
	bound := new(big.Int).Exp(maximum, big.NewInt(int64(len(spec.Route))), nil)
	slots := spec.slotRows()
	bound.Mul(bound, big.NewInt(int64(slots)))
	if spec.Admission != nil && bound.Cmp(admissionFloor) < 0 {
		bound.Set(admissionFloor)
	}
	work := xsum.ChainWork{Hops: len(spec.Route) - 2, Terms: 1, Blocks: (slots-1)/8192 + 1}
	if spec.Admission != nil {
		work.MinLanes = 2
	}
	if spec.Row != nil && spec.Row.three() {
		// Three owners: C's input times B's and A's combination weights and the
		// evaluator's weight, summed over both combination levels.
		first, second := spec.Row.levelTerms()
		bound.Mul(bound, maximum)
		bound.Mul(bound, big.NewInt(int64(first*second)))
		work.Hops = 2
		// The third owner's probe adds every forwarded combination once per block.
		work.Terms = max(spec.Row.Inputs, first, second, len(spec.Row.Branches))
		work.FinalTerms = 1
	} else if spec.Row != nil {
		work.Terms = spec.Row.Inputs
		// A certified expansion may reuse one uploaded basis factor in several
		// distinct terms. Budget the terms, without uploading that factor again.
		for _, branch := range spec.Row.Branches {
			work.Terms = max(work.Terms, len(branch.Inputs))
		}
		work.FinalTerms = 1
		if spec.Row.Packed {
			for _, o := range spec.Row.Outputs {
				work.Packing = max(work.Packing, len(o.Totals)+1)
			}
		}
		bound.Mul(bound, big.NewInt(int64(work.Terms)))
	}
	p, err := xsum.ChainProfile(bound, work)
	if err != nil {
		return nil, err
	}
	// Reject an oversized output working set before key generation or uploads.
	sizes := []int{len(spec.Totals)}
	if spec.Row != nil {
		sizes = nil
		for _, o := range spec.Row.Outputs {
			sizes = append(sizes, len(o.Totals))
		}
	}
	for _, size := range sizes {
		if _, err = xsum.NewChainTotals(p, nil, size); err != nil {
			if err.Error() == "chain output tile exceeds the resident budget" {
				if next, ok := smallerRowOutputs(spec.Row); ok {
					spec.Row = next
					return newChainSession(f, spec, a)
				}
			}
			return nil, err
		}
	}
	// The transport caps an authenticated packet at 128 MiB. Include a
	// conservative allowance for binary field lengths and packet metadata.
	fits := func(raw, parts int) bool {
		overhead := 4096 + 64*len(p.Params)*(parts+2)
		return uint64(raw+overhead+2)/3*4 <= 128<<20
	}
	names := map[string]bool{}
	for hop := 0; hop <= work.Hops; hop++ {
		key := spec.Route[hop]
		seeded := !names[key]
		names[key] = true
		level := p.Params[0].MaxLevel() - hop
		raw, e := xsum.ChainBytes(p, level, len(names), seeded)
		if e != nil {
			return nil, e
		}
		if !fits(raw, len(names)) {
			return nil, errors.New("Chain row exceeds the available transfer buffer before work can begin")
		}
		outputs := 0
		if hop == work.Hops {
			outputs = len(spec.Totals)
			if spec.Row != nil {
				outputs = 0
				for _, size := range sizes {
					outputs = max(outputs, size)
				}
			}
		}
		raw, e = xsum.ChainBytes(p, level, 1, true)
		if e != nil {
			return nil, e
		}
		if !fits(raw*(outputs+1), outputs+1) {
			if hop == work.Hops {
				if next, ok := smallerRowOutputs(spec.Row); ok {
					spec.Row = next
					return newChainSession(f, spec, a)
				}
			}
			return nil, errors.New("Chain release exceeds the available transfer buffer before work can begin")
		}
	}
	records := []map[string]interface{}{}
	for _, par := range p.Params {
		records = append(records, xsum.StandardRecord(par))
	}
	digest := sha256.Sum256(append(append([]byte("dsVert chain plan v1\x00"), f.context...), canonical(struct {
		Spec       chainSpec
		Parameters []map[string]interface{}
	}{spec, records})...))
	s := &chainSession{f: f, spec: spec, digest: digest, profile: p, maximum: maximum, bound: bound, members: members, keys: map[string]*xsum.Evaluator{}, agreement: map[string]bool{}, keyReceived: map[string]bool{}, phase: "agreement", stage: 1}
	if spec.Admission != nil {
		if s.adm, err = newChainAdmission(s, a); err != nil {
			return nil, err
		}
	}
	for _, peer := range members {
		if peer == f.self.Body.Key {
			continue
		}
		if _, err = os.Lstat(incidentPath(f, peer)); err == nil {
			return nil, errors.New("This chain has an uncleared consistency incident")
		} else if !os.IsNotExist(err) {
			return nil, err
		}
		paths, err := filepath.Glob(incidentPath(f, peer) + ".*.pending")
		if err != nil || len(paths) > 0 {
			return nil, errCrossPending
		}
	}
	return s, nil
}
func (s *chainSession) tag(action string) string {
	return "chain/" + hex.EncodeToString(s.digest[:]) + "/" + action
}
func (s *chainSession) checkIncident() error {
	for _, peer := range s.members {
		if peer != s.f.self.Body.Key {
			if err := s.incidentState(peer).checkIncident(); err != nil {
				return err
			}
		}
	}
	return nil
}
func (s *chainSession) seal(peer, step string, v interface{}) (string, error) {
	if err := s.checkIncident(); err != nil {
		return "", err
	}
	data, binary := crossBinary(v)
	if !binary {
		data = canonical(v)
	}
	return s.f.seal(peer, s.tag(step), data)
}
func (s *chainSession) open(peer, step, message string, v interface{}) error {
	if err := s.checkIncident(); err != nil {
		return err
	}
	data, err := s.f.open(peer, s.tag(step), message)
	if err != nil {
		return err
	}
	if binary, err := readCrossBinary(data, v); binary {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(interface{})) != io.EOF {
		return errors.New("Invalid authenticated chain message")
	}
	return nil
}
func (s *chainSession) broadcast(step string, v interface{}) (map[string]string, error) {
	out := map[string]string{}
	for _, peer := range s.members {
		if peer == s.f.self.Body.Key {
			continue
		}
		m, err := s.seal(peer, step, v)
		if err != nil {
			return nil, err
		}
		out[peer] = m
	}
	return out, nil
}
func (s *chainSession) agreements() (map[string]string, error) {
	if s.phase != "agreement" {
		return nil, errors.New("Unexpected chain agreement")
	}
	if s.epoch != nil {
		return nil, errors.New("Chain agreement already supplied")
	}
	var err error
	wantPacking := s.profile.Chain.Packing > 0
	if s.spec.Row != nil {
		wantPacking = false
		for _, out := range s.spec.Row.Outputs {
			if s.spec.Row.packs(out.Owner) && out.Owner != s.f.self.Body.Key {
				wantPacking = true
			}
		}
	}
	s.epoch, err = s.f.acquireChainKeys(s.profile, wantPacking)
	if err != nil {
		return nil, err
	}
	s.generations, s.peerHasKeys = map[string]string{}, map[string]bool{}
	var fresh [32]byte
	if _, err = rand.Read(fresh[:]); err != nil {
		return nil, err
	}
	domain := hex.EncodeToString(fresh[:])
	s.domains = map[string]string{s.f.self.Body.Key: domain}
	known := map[string]string{}
	for peer, cached := range s.epoch.peers {
		known[peer] = cached.Generation
	}
	return s.broadcast("agreement", chainAgreement{Digest: s.digest, Generation: s.epoch.generation, Domain: domain, Known: known})
}
func (s *chainSession) confirm(peer, message string) error {
	if s.phase != "agreement" || peer == s.f.self.Body.Key || s.agreement[peer] || !s.contains(peer) {
		return errors.New("Unexpected chain confirmation")
	}
	if s.epoch == nil {
		return errors.New("Begin the local chain agreement first")
	}
	var agreement chainAgreement
	if err := s.open(peer, "agreement", message, &agreement); err != nil {
		return err
	}
	if agreement.Digest != s.digest || len(agreement.Generation) != 64 || len(agreement.Domain) != 64 {
		return errors.New("Owners received different chain plans")
	}
	s.generations[peer] = agreement.Generation
	s.domains[peer] = agreement.Domain
	s.peerHasKeys[peer] = agreement.Known[s.f.self.Body.Key] == s.epoch.generation
	s.agreement[peer] = true
	if len(s.agreement) == len(s.members)-1 {
		// Fresh owner-contributed domains keep seed streams independent even
		// when an analyst repeats a job name within the same key epoch.
		ordered := []string{}
		for _, key := range s.members {
			ordered = append(ordered, s.domains[key])
		}
		s.digest = sha256.Sum256(append(s.digest[:], canonical(ordered)...))
		s.phase = "keys"
	}
	return nil
}
func (s *chainSession) contains(peer string) bool {
	for _, key := range s.members {
		if key == peer {
			return true
		}
	}
	return false
}
func (s *chainSession) keyMessages() (map[string]string, error) {
	if s.spec.Row != nil && s.spec.Row.Packed {
		return s.rowKeyMessages()
	}
	if s.phase != "keys" || s.own != nil {
		return nil, errors.New("Unexpected chain key request")
	}
	o, err := s.epoch.owner.ForJob(s.profile, s.digest)
	if err != nil {
		return nil, err
	}
	s.own = o
	if err = s.evaluatorFromEpoch(s.f.self.Body.Key, s.epoch.public); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, peer := range s.members {
		if peer == s.f.self.Body.Key {
			continue
		}
		message := chainKeyMessage{Generation: s.epoch.generation}
		if !s.peerHasKeys[peer] {
			message.Keys = s.epoch.public
		}
		out[peer], err = s.seal(peer, "keys", message)
		if err != nil {
			return nil, err
		}
	}
	s.ready()
	return out, err
}
func (s *chainSession) acceptKeys(peer, message string) error {
	if s.spec.Row != nil && s.spec.Row.Packed {
		return s.acceptRowKeys(peer, message)
	}
	if s.phase != "keys" || peer == s.f.self.Body.Key || s.keyReceived[peer] || !s.contains(peer) {
		return errors.New("Unexpected chain keys")
	}
	var keys chainKeyMessage
	if err := s.open(peer, "keys", message, &keys); err != nil {
		return err
	}
	if err := s.acceptEpochKey(peer, keys); err != nil {
		return err
	}
	s.keyReceived[peer] = true
	s.ready()
	return nil
}
func (s *chainSession) ready() {
	if s.spec.Row != nil && s.spec.Row.Packed && s.sentKeyLanes != len(s.profile.Params) {
		return
	}
	if s.own != nil && len(s.keyReceived) == len(s.members)-1 {
		s.phase = "run"
		if s.epoch.uncached {
			s.epoch.public = nil
			s.epoch.peers = nil
			s.partialKeys = nil
			s.partialCount = nil
		}
	}
}
func (s *chainSession) blocks() int { return (s.spec.slotRows()-1)/s.profile.Params[0].N() + 1 }

// Slots carrying factors: the aligned rows, times the slots per row of a
// three-owner graph. Admission and disclosure rules use the aligned rows.
func (spec chainSpec) slotRows() int {
	if spec.Row != nil && spec.Row.three() && spec.Row.Slots > 1 {
		return spec.Rows * spec.Row.Slots
	}
	if spec.Admission != nil {
		// One lane per owner on the route (main and one per key holder), then the slot of ones.
		return len(spec.Route)*spec.Rows + 1
	}
	return spec.Rows
}
func (s *chainSession) values(values []*big.Int, block int) error {
	n := s.profile.Params[0].N()
	if len(values) != min(n, s.spec.slotRows()-block*n) {
		return errors.New("Local factor does not match the aligned block")
	}
	for _, v := range values {
		if v == nil || new(big.Int).Abs(v).Cmp(s.maximum) > 0 {
			return errors.New("Local factor exceeds the committed integer bound")
		}
	}
	return nil
}
func (s *chainSession) local(values []*big.Int, block int) ([]*big.Int, error) {
	if err := s.values(values, block); err != nil {
		return nil, err
	}
	if s.adm != nil {
		return s.admissionFactor(values, block)
	}
	return values, nil
}
func (s *chainSession) sendRow(values []*big.Int) (string, error) {
	if s.phase != "run" {
		return "", errors.New("Unexpected chain row send")
	}
	if s.stage == 1 && s.f.self.Body.Key == s.spec.Route[0] && s.row == nil {
		values, err := s.local(values, s.block)
		if err != nil {
			return "", err
		}
		u, err := s.own.EncryptSlots(uint64(s.block), values)
		if err != nil {
			return "", err
		}
		message, err := s.seal(s.spec.Route[1], fmt.Sprintf("row/%d/1", s.block), u)
		if err == nil {
			s.sentRows++
		}
		return message, err
	}
	if s.row == nil || !s.verifiedRow || s.rowStage+1 != s.stage || s.rowBlock != s.block || s.f.self.Body.Key != s.spec.Route[s.rowStage] {
		return "", errors.New("Verify the received row before forwarding")
	}
	values, err := s.local(values, s.block)
	if err != nil {
		return "", err
	}
	count, before := 0, 0
	for i, key := range s.spec.Route[1 : len(s.spec.Route)-1] {
		if key == s.f.self.Body.Key {
			count++
			if i+1 < s.rowStage {
				before++
			}
		}
	}
	id := uint64(s.block*count + before)
	row, err := s.own.Forward(s.row, id, values, s.keys)
	if err != nil {
		return "", err
	}
	seeded := s.f.self.Body.Key
	for _, name := range s.row.Names {
		if name == seeded {
			seeded = ""
			break
		}
	}
	packet, err := xsum.PackChain(s.profile, row, seeded, id)
	if err != nil {
		return "", err
	}
	message, err := s.seal(s.spec.Route[s.stage], fmt.Sprintf("row/%d/%d", s.block, s.stage), packet)
	if err == nil {
		s.row = nil
		s.sentRows++
		s.verifiedRow = false
	}
	return message, err
}
func (s *chainSession) names() []string {
	out := []string{}
	seen := map[string]bool{}
	for _, name := range s.spec.Route[:s.stage] {
		if !seen[name] {
			out = append(out, name)
			seen[name] = true
		}
	}
	return out
}
func (s *chainSession) receiveRow(message string) error {
	if s.phase != "run" || s.f.self.Body.Key != s.spec.Route[s.stage] || s.row != nil {
		return errors.New("Unexpected chain row")
	}
	peer := s.spec.Route[s.stage-1]
	tag := fmt.Sprintf("row/%d/%d", s.block, s.stage)
	var row *xsum.KeyedRow
	var err error
	if s.stage == 1 {
		var u xsum.Upload
		if err = s.open(peer, tag, message, &u); err != nil {
			return err
		}
		if u.ID != uint64(s.block) {
			return errors.New("Unexpected chain block")
		}
		row, err = s.keys[peer].Slots(u)
	} else {
		var p xsum.ChainPacket
		if err = s.open(peer, tag, message, &p); err != nil {
			return err
		}
		row, err = xsum.UnpackChain(s.profile, s.digest, p)
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(canonical(row.Names), canonical(s.names())) || row.Main[0].Level() != s.profile.Params[0].MaxLevel()-(s.stage-1) {
		return errors.New("Row differs from the committed chain route")
	}
	s.row = row
	s.rowStage = s.stage
	s.rowBlock = s.block
	s.verifiedRow = false
	return nil
}
func (s *chainSession) releaseTag() string {
	if s.releaseLabel != "" {
		return s.releaseLabel
	}
	if s.final {
		return "total"
	}
	return fmt.Sprintf("probe/%d/%d", s.block, s.stage)
}
func (s *chainSession) releasePlan() (xsum.ChainRelease, error) {
	outputs := 0
	if s.final {
		outputs = len(s.spec.Totals)
	}
	return xsum.PlannedChainRelease(s.profile, s.stage-1, outputs, s.names())
}
func (s *chainSession) incidentState(peer string) *crossSession {
	digest := sha256.Sum256(append(s.digest[:], []byte(s.releaseTag())...))
	return &crossSession{f: s.f, peer: peer, digest: digest}
}
func (s *chainSession) record(reason string) error {
	for _, peer := range s.members {
		if peer == s.f.self.Body.Key {
			continue
		}
		if err := s.incidentState(peer).record(reason); err != nil {
			return err
		}
	}
	s.pending = reason == "verification pending"
	return nil
}
func (s *chainSession) release() (map[string]string, xsum.Parts, xsum.ChainRelease, error) {
	zero := xsum.Parts{}
	empty := xsum.ChainRelease{}
	if !s.final && s.stage == len(s.spec.Route)-1 {
		return nil, zero, empty, errors.New("Final rows are checked with the whole-cohort totals")
	}
	if s.left || s.f.self.Body.Key != s.spec.Route[s.stage] || (!s.final && s.phase != "run") || (s.final && s.phase != "total") {
		return nil, zero, empty, errors.New("Unexpected chain evaluator release")
	}
	var batch *xsum.ChainTotals
	var err error
	if s.final {
		if s.row != nil || s.accumulated != s.blocks() {
			return nil, zero, empty, errors.New("Chain totals are incomplete")
		}
		batch = s.totals
	} else {
		if s.row == nil {
			return nil, zero, empty, errors.New("Missing row for chain probe")
		}
		batch, err = xsum.NewChainTotals(s.profile, s.keys, 0)
		if err == nil {
			err = batch.Add(s.row, nil)
		}
		if err != nil {
			return nil, zero, empty, err
		}
	}
	requests, left, plan, err := batch.Finish()
	if err != nil {
		return nil, zero, empty, err
	}
	derived, err := s.releasePlan()
	if err != nil || !bytes.Equal(canonical(plan), canonical(derived)) {
		return nil, zero, empty, errors.New("Chain release metadata differs from its plan")
	}
	if err = s.record("verification pending"); err != nil {
		return nil, zero, empty, err
	}
	messages := map[string]string{}
	for _, peer := range plan.Names {
		if peer == s.f.self.Body.Key {
			request := requests[peer]
			s.ownRequest = &request
			messages[peer] = ""
			continue
		}
		messages[peer], err = s.seal(peer, s.releaseTag()+"/share", requests[peer])
		if err != nil {
			return nil, zero, empty, err
		}
	}
	s.left = true
	return messages, left, plan, nil
}
func (s *chainSession) share(message string) (xsum.Parts, []uint64, error) {
	if s.shared || s.phase != "run" && s.phase != "total" {
		return xsum.Parts{}, nil, errors.New("Unexpected chain share")
	}
	holder := false
	for _, key := range s.names() {
		holder = holder || key == s.f.self.Body.Key
	}
	if !holder {
		return xsum.Parts{}, nil, errors.New("This owner has no part in this release")
	}
	var request xsum.Request
	if s.spec.Route[s.stage] == s.f.self.Body.Key {
		if s.ownRequest == nil || message != "" {
			return xsum.Parts{}, nil, errors.New("Missing local chain contribution")
		}
		request = *s.ownRequest
		s.ownRequest = nil
	} else if err := s.open(s.spec.Route[s.stage], s.releaseTag()+"/share", message, &request); err != nil {
		return xsum.Parts{}, nil, err
	}
	plan, err := s.releasePlan()
	if err != nil {
		return xsum.Parts{}, nil, err
	}
	parts, alpha, err := s.own.ShareChain(request, plan)
	if err != nil {
		return xsum.Parts{}, nil, err
	}
	if err = s.record("verification pending"); err != nil {
		return xsum.Parts{}, nil, err
	}
	s.shared = true
	return parts, alpha, nil
}
func (s *chainSession) checked(valid bool) (map[string]string, error) {
	if s.phase != "run" && s.phase != "total" {
		return nil, errors.New("Unexpected chain verification")
	}
	if !valid {
		err := s.record("chain consistency check failed")
		s.close()
		s.f.closeChainKeys()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("Chain verification failed; participating owners are locked")
	}
	holder := false
	for _, key := range s.names() {
		holder = holder || key == s.f.self.Body.Key
	}
	if holder && !s.shared || s.f.self.Body.Key == s.spec.Route[s.stage] && !s.left {
		return nil, errors.New("Complete every planned chain contribution first")
	}
	out, err := s.broadcast(s.releaseTag()+"/verified", true)
	if err == nil {
		s.phase = "ack"
		s.acked = map[string]bool{}
	}
	return out, err
}
func (s *chainSession) acknowledge(peer, message string) error {
	if s.phase != "ack" || s.acked[peer] || peer == s.f.self.Body.Key || !s.contains(peer) {
		return errors.New("Unexpected chain acknowledgement")
	}
	var valid bool
	if err := s.open(peer, s.releaseTag()+"/verified", message, &valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("Peer did not verify the chain")
	}
	s.acked[peer] = true
	if len(s.acked) < len(s.members)-1 {
		return nil
	}
	if s.pending {
		for _, peer := range s.members {
			if peer != s.f.self.Body.Key {
				if err := s.incidentState(peer).complete(); err != nil {
					return err
				}
			}
		}
		s.pending = false
	}
	if s.final {
		if s.adm != nil {
			// The verified masked totals are with the client; keep only the
			// admission secrets for the key holders' checks of step 6.
			s.dropKeys()
			s.phase = "admission"
			return nil
		}
		s.close()
		return nil
	}
	if s.row != nil {
		s.verifiedRow = true
	}
	s.shared = false
	s.left = false
	if s.stage < len(s.spec.Route)-1 {
		s.stage++
		s.phase = "run"
	} else if s.block+1 < s.blocks() {
		s.block++
		s.stage = 1
		s.phase = "run"
	} else {
		s.final = true
		s.phase = "total"
	}
	return nil
}
func (s *chainSession) accumulate(weights [][]*big.Int) error {
	if s.row == nil || s.rowStage != len(s.spec.Route)-1 || s.rowBlock != s.accumulated || s.f.self.Body.Key != s.spec.Route[len(s.spec.Route)-1] || len(weights) != len(s.spec.Totals) {
		return errors.New("Unexpected final chain block")
	}
	for _, w := range weights {
		if err := s.values(w, s.rowBlock); err != nil {
			return err
		}
	}
	var err error
	if s.adm != nil {
		if weights, err = s.admissionWeights(weights, s.rowBlock); err != nil {
			return err
		}
	}
	if s.totals == nil {
		s.totals, err = xsum.NewChainTotals(s.profile, s.keys, len(weights))
		if err != nil {
			return err
		}
	}
	if err = s.totals.Add(s.row, weights); err != nil {
		return err
	}
	s.accumulated++
	s.row = nil
	s.verifiedRow = false
	return nil
}
func (s *chainSession) close() {
	if s.phase == "closed" {
		return
	}
	s.dropKeys()
	if s.adm != nil {
		s.adm.clear()
	}
	s.phase = "closed"
	if s.pending && s.f.chainKeys != nil {
		s.f.closeChainKeys()
	}
	compactCrossHeap()
}

func (s *chainSession) dropKeys() {
	if s.own != nil {
		s.own.Close()
	}
	s.own = nil
	if s.epoch != nil {
		s.epoch.refs--
		if s.epoch.uncached && s.epoch.refs == 0 {
			s.epoch.owner.Close()
		}
		s.epoch = nil
		s.f.trimChainKeys()
	}
	s.ownRequest = nil
	s.keys = nil
	s.row = nil
	s.totals = nil
	// Each job constructed its own NTT tables. Keeping these in completed
	// output tiles retained a full parameter set until the entire pass closed.
	s.profile = xsum.Profile{}
	s.maximum, s.bound = nil, nil
	s.agreement, s.keyReceived, s.acked = nil, nil, nil
	s.generations, s.domains, s.peerHasKeys = nil, nil, nil
	s.partialKeys, s.partialCount = nil, nil
}

func (s *chainSession) nextBlock() error {
	if s.phase != "run" || s.stage != len(s.spec.Route)-1 {
		return errors.New("Unexpected chain block completion")
	}
	roles := 0
	for _, key := range s.spec.Route[:len(s.spec.Route)-1] {
		if key == s.f.self.Body.Key {
			roles++
		}
	}
	if s.sentRows != (s.block+1)*roles {
		return errors.New("Complete every local row send before advancing the chain")
	}
	if s.f.self.Body.Key == s.spec.Route[len(s.spec.Route)-1] && (s.row != nil || s.accumulated != s.block+1) {
		return errors.New("Accumulate the final row before advancing the chain")
	}
	if s.block+1 < s.blocks() {
		s.block++
		s.stage = 1
	} else {
		s.final = true
		s.phase = "total"
	}
	return nil
}
