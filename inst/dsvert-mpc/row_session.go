package main

// A two-owner protected-row graph. Uploaded basis factors are checked once,
// combined locally, and reused for all planned owner-local evaluations. Only
// authorized totals and independent probes have a release operation.
import (
	"bytes"
	"errors"
	"fmt"
	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"math/big"
	"os"
	"path/filepath"
)

type rowBranch struct {
	Inputs []int
	Send   bool
}
type rowOutput struct {
	Branch int
	Owner  string
	Totals []string
}
type rowGraph struct {
	PackedOwner string
	Packed      bool
	Inputs      int
	Branches    []rowBranch
	Outputs     []rowOutput
	Root        string
	Joint       bool
}
type rowSession struct {
	spool                                        string
	s                                            *chainSession
	inputs                                       []*xsum.KeyedRow
	probe                                        *xsum.ChainTotals
	totals                                       []*xsum.ChainTotals
	current                                      *xsum.KeyedRow
	uploaded, received, branch, output, released int
	evaluated                                    map[int]bool
	sent, checked                                bool
	releaseIndex                                 int // -1: current block's input probe; otherwise final output tile
	request                                      *xsum.Request
	left, shared                                 bool
}

func (g *rowGraph) packs(owner string) bool {
	return g.Packed && (g.PackedOwner == "" || g.PackedOwner == owner)
}

func validateRowGraph(f *federation, spec chainSpec, a crossAdmission) error {
	g := spec.Row
	if g == nil || len(spec.Route) != 3 || spec.Route[0] != spec.Route[2] || g.Inputs < 1 || len(g.Branches) < 1 || len(g.Outputs) < 1 {
		return errors.New("Invalid protected-row graph")
	}
	if g.PackedOwner != "" && g.PackedOwner != spec.Route[0] && g.PackedOwner != spec.Route[1] {
		return errors.New("Unknown packed row evaluator")
	}
	seen := map[string]bool{}
	for _, b := range g.Branches {
		if len(b.Inputs) < 1 {
			return errors.New("Empty row combination")
		}
		indices := map[int]bool{}
		for _, i := range b.Inputs {
			if i < 0 || i >= g.Inputs || indices[i] {
				return errors.New("Invalid row combination input")
			}
			indices[i] = true
		}
	}
	for _, o := range g.Outputs {
		if o.Branch < 0 || o.Branch >= len(g.Branches) || len(o.Totals) < 1 || o.Owner != spec.Route[0] && o.Owner != spec.Route[1] || o.Owner == spec.Route[0] && !g.Branches[o.Branch].Send {
			return errors.New("Invalid row evaluation")
		}
		for _, name := range o.Totals {
			if name == "" || seen[name] || o.Owner == f.self.Body.Key && !a.Variables[name] {
				return errors.New("Unauthorized row total")
			}
			seen[name] = true
		}
	}
	if len(seen) != len(spec.Totals) {
		return errors.New("Incomplete row total graph")
	}
	for _, name := range spec.Totals {
		if !seen[name] {
			return errors.New("Unknown row total")
		}
	}
	if g.Joint {
		grant := crossJobs[a.Grant]
		if grant == nil || !grant.session.admitted || grant.session.f != f || grant.session.spec.Root != g.Root || grant.session.spec.Alignment != spec.Alignment || grant.session.spec.Rows != spec.Rows || len(grant.session.counts) == 0 || grant.session.counts[0] != a.Eligible || grant.session.decision.Columns != fmt.Sprintf("%020d", a.Columns) || a.Eligible < a.Subset || a.Eligible > spec.Rows || float64(a.Columns) > a.GLM*float64(a.Eligible) {
			return errors.New("Protected rows require the completed model admission")
		}
	}
	return nil
}
func newRowSession(s *chainSession) *rowSession {
	return &rowSession{s: s, totals: make([]*xsum.ChainTotals, len(s.spec.Row.Outputs)), evaluated: map[int]bool{}, releaseIndex: -1}
}
func (r *rowSession) self() string     { return r.s.f.self.Body.Key }
func (r *rowSession) graph() *rowGraph { return r.s.spec.Row }
func (r *rowSession) tag() string {
	if r.releaseIndex < 0 {
		return fmt.Sprintf("row-probe/%d", r.s.block)
	}
	return fmt.Sprintf("row-total/%d", r.releaseIndex)
}
func (r *rowSession) plan() (xsum.ChainRelease, error) {
	if r.releaseIndex < 0 {
		return xsum.PlannedChainRelease(r.s.profile, 0, 0, r.s.spec.Route[:1])
	}
	if r.graph().packs(r.evaluator()) {
		return xsum.PlannedChainRelease(r.s.profile, 1, len(r.graph().Outputs[r.releaseIndex].Totals), r.s.spec.Route[:2], r.evaluator())
	}
	return xsum.PlannedChainRelease(r.s.profile, 1, len(r.graph().Outputs[r.releaseIndex].Totals), r.s.spec.Route[:2])
}
func (r *rowSession) evaluator() string {
	if r.releaseIndex < 0 {
		return r.s.spec.Route[1]
	}
	return r.graph().Outputs[r.releaseIndex].Owner
}
func (r *rowSession) upload(v []*big.Int) (string, error) {
	s := r.s
	if s.phase != "run" || r.checked || r.self() != s.spec.Route[0] || r.uploaded >= r.graph().Inputs {
		return "", errors.New("Unexpected row factor upload")
	}
	if err := s.values(v, s.block); err != nil {
		return "", err
	}
	id := uint64(s.block*r.graph().Inputs + r.uploaded)
	u, err := s.own.EncryptSlots(id, v)
	if err != nil {
		return "", err
	}
	m, err := s.seal(s.spec.Route[1], fmt.Sprintf("row-input/%d", id), u)
	if err == nil {
		r.uploaded++
	}
	return m, err
}
func (r *rowSession) receiveInput(message string) error {
	s := r.s
	if s.phase != "run" || r.checked || r.self() != s.spec.Route[1] || r.received >= r.graph().Inputs {
		return errors.New("Unexpected row input")
	}
	id := uint64(s.block*r.graph().Inputs + r.received)
	var u xsum.Upload
	if err := s.open(s.spec.Route[0], fmt.Sprintf("row-input/%d", id), message, &u); err != nil {
		return err
	}
	if u.ID != id {
		return errors.New("Unexpected row input sequence")
	}
	row, err := s.keys[s.spec.Route[0]].Slots(u)
	if err != nil {
		return err
	}
	if r.probe == nil {
		r.probe, err = xsum.NewChainTotals(s.profile, s.keys, 0)
		if err != nil {
			return err
		}
	}
	if err = r.probe.Add(row, nil); err != nil {
		return err
	}
	r.inputs = append(r.inputs, row)
	r.received++
	return nil
}
func (r *rowSession) combine(weights [][]*big.Int) error {
	s := r.s
	if s.phase != "run" || !r.checked || r.self() != s.spec.Route[1] || r.current != nil || r.branch >= len(r.graph().Branches) {
		return errors.New("Unexpected row combination")
	}
	b := r.graph().Branches[r.branch]
	if len(weights) != len(b.Inputs) {
		return errors.New("Incomplete row combination")
	}
	rows := make([]*xsum.KeyedRow, len(weights))
	for i, w := range weights {
		if err := s.values(w, s.block); err != nil {
			return err
		}
		rows[i] = r.inputs[b.Inputs[i]]
	}
	row, err := s.own.ForwardTerms(rows, uint64(s.block*len(r.graph().Branches)+r.branch), weights, s.keys)
	if err == nil {
		r.current = row
		if r.branch == len(r.graph().Branches)-1 {
			r.inputs = nil
		}
	}
	return err
}
func (r *rowSession) evaluate(index int, weights [][]*big.Int) error {
	s := r.s
	g := r.graph()
	if s.phase != "run" || !r.checked || r.current == nil || index < 0 || index >= len(g.Outputs) || r.evaluated[index] {
		return errors.New("Unexpected local row evaluation")
	}
	o := g.Outputs[index]
	if o.Owner != r.self() || o.Branch != r.branch || len(weights) != len(o.Totals) {
		return errors.New("Row evaluation differs from its plan")
	}
	for _, w := range weights {
		if err := s.values(w, s.block); err != nil {
			return err
		}
	}
	var err error
	if r.totals[index] == nil {
		r.totals[index], err = xsum.NewChainTotals(s.profile, s.keys, len(weights))
		if err == nil {
			if r.graph().packs(r.self()) {
				r.totals[index].SetEvaluator(r.self())
			}
			if r.spool == "" {
				r.spool, err = os.MkdirTemp("", "dsvert-row-")
			}
			if err == nil {
				r.totals[index].SetSpool(filepath.Join(r.spool, fmt.Sprintf("tile-%d", index)))
			}
		}
		if err != nil {
			return err
		}
	}
	if err = r.totals[index].Add(r.current, weights); err != nil {
		return err
	}
	r.evaluated[index] = true
	return nil
}
func (r *rowSession) forward() (string, error) {
	s := r.s
	if s.phase != "run" || !r.checked || r.current == nil || r.sent || r.self() != s.spec.Route[1] || !r.graph().Branches[r.branch].Send {
		return "", errors.New("Unexpected protected row forward")
	}
	id := uint64(s.block*len(r.graph().Branches) + r.branch)
	p, err := xsum.PackChain(s.profile, r.current, r.self(), id)
	if err != nil {
		return "", err
	}
	m, err := s.seal(s.spec.Route[0], fmt.Sprintf("row-forward/%d", id), p)
	if err == nil {
		r.sent = true
	}
	return m, err
}
func (r *rowSession) receiveRow(message string) error {
	s := r.s
	if s.phase != "run" || !r.checked || r.current != nil || r.self() != s.spec.Route[0] || r.branch >= len(r.graph().Branches) || !r.graph().Branches[r.branch].Send {
		return errors.New("Unexpected protected row")
	}
	id := uint64(s.block*len(r.graph().Branches) + r.branch)
	var p xsum.ChainPacket
	if err := s.open(s.spec.Route[1], fmt.Sprintf("row-forward/%d", id), message, &p); err != nil {
		return err
	}
	if p.SeedID != id || p.SeedOwner != s.spec.Route[1] || p.Level != s.profile.Params[0].MaxLevel()-1 || !bytes.Equal(canonical(p.Names), canonical(s.spec.Route[:2])) {
		return errors.New("Protected row differs from the graph")
	}
	row, err := xsum.UnpackChain(s.profile, s.digest, p)
	if err == nil {
		r.current = row
		r.sent = true
	}
	return err
}
func (r *rowSession) next() error {
	s := r.s
	g := r.graph()
	if s.phase != "run" || !r.checked || r.branch >= len(g.Branches) {
		return errors.New("Unexpected row completion")
	}
	if g.Branches[r.branch].Send && !r.sent {
		return errors.New("Complete the planned row transfer first")
	}
	for i, o := range g.Outputs {
		if o.Branch == r.branch && o.Owner == r.self() && !r.evaluated[i] {
			return errors.New("Complete every local row evaluation first")
		}
	}
	r.current = nil
	r.sent = false
	r.branch++
	if r.branch == len(g.Branches) {
		r.inputs = nil
		r.probe = nil
		r.branch = 0
		r.uploaded = 0
		r.received = 0
		r.checked = false
		r.evaluated = map[int]bool{}
		s.block++
		if s.block == s.blocks() {
			s.phase = "row-total"
			r.releaseIndex = 0
		}
	}
	return nil
}
func (r *rowSession) release() (map[string]string, xsum.Parts, xsum.ChainRelease, error) {
	s := r.s
	empty := xsum.Parts{}
	zero := xsum.ChainRelease{}
	if r.left || r.self() != r.evaluator() || r.releaseIndex < 0 && (s.phase != "run" || r.received != r.graph().Inputs || r.checked) || r.releaseIndex >= 0 && s.phase != "row-total" {
		return nil, empty, zero, errors.New("Unexpected protected-row release")
	}
	batch := r.probe
	if r.releaseIndex >= 0 {
		batch = r.totals[r.releaseIndex]
	}
	if batch == nil {
		return nil, empty, zero, errors.New("Missing row accumulation")
	}
	requests, left, plan, err := batch.Finish()
	if err != nil {
		return nil, empty, zero, err
	}
	derived, err := r.plan()
	if err != nil || !bytes.Equal(canonical(derived), canonical(plan)) {
		return nil, empty, zero, errors.New("Row release differs from its plan")
	}
	s.releaseLabel = r.tag()
	if err = s.record("verification pending"); err != nil {
		return nil, empty, zero, err
	}
	messages := map[string]string{}
	for _, name := range plan.Names {
		if name == r.self() {
			q := requests[name]
			r.request = &q
			continue
		}
		messages[name], err = s.seal(name, r.tag()+"/share", requests[name])
		if err != nil {
			return nil, empty, zero, err
		}
	}
	r.left = true
	return messages, left, plan, nil
}
func (r *rowSession) share(message string) (xsum.Parts, []uint64, error) {
	s := r.s
	if r.shared || r.releaseIndex < 0 && (s.phase != "run" || r.checked || r.self() != s.spec.Route[0] || r.uploaded != r.graph().Inputs) || r.releaseIndex >= 0 && s.phase != "row-total" {
		return xsum.Parts{}, nil, errors.New("Unexpected protected-row share")
	}
	var request xsum.Request
	if r.self() == r.evaluator() {
		if r.request == nil || message != "" {
			return xsum.Parts{}, nil, errors.New("Missing local row share")
		}
		request = *r.request
		r.request = nil
	} else if err := s.open(r.evaluator(), r.tag()+"/share", message, &request); err != nil {
		return xsum.Parts{}, nil, err
	}
	plan, err := r.plan()
	if err != nil {
		return xsum.Parts{}, nil, err
	}
	parts, alpha, err := s.own.ShareChain(request, plan)
	if err != nil {
		return xsum.Parts{}, nil, err
	}
	s.releaseLabel = r.tag()
	if err = s.record("verification pending"); err != nil {
		return xsum.Parts{}, nil, err
	}
	r.shared = true
	return parts, alpha, nil
}
func (r *rowSession) verify(valid bool) (map[string]string, error) {
	s := r.s
	if !valid {
		err := s.record("row consistency check failed")
		r.close()
		s.f.closeChainKeys()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("Protected-row verification failed; participating owners are locked")
	}
	holder := r.releaseIndex >= 0 || r.self() == s.spec.Route[0]
	if s.phase != "run" && s.phase != "row-total" || holder && !r.shared || r.self() == r.evaluator() && !r.left {
		return nil, errors.New("Complete every planned row contribution first")
	}
	messages, err := s.broadcast(r.tag()+"/verified", true)
	if err == nil {
		s.phase = "row-ack"
	}
	return messages, err
}
func (r *rowSession) ack(peer, message string) error {
	s := r.s
	if s.phase != "row-ack" || peer == r.self() || !s.contains(peer) {
		return errors.New("Unexpected row acknowledgement")
	}
	var valid bool
	if err := s.open(peer, r.tag()+"/verified", message, &valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("Peer did not verify the protected row")
	}
	if s.pending {
		for _, p := range s.members {
			if p != r.self() {
				if err := s.incidentState(p).complete(); err != nil {
					return err
				}
			}
		}
		s.pending = false
	}
	r.left = false
	r.shared = false
	s.releaseLabel = ""
	if r.releaseIndex < 0 {
		r.checked = true
		r.probe = nil
		s.phase = "run"
	} else {
		r.totals[r.releaseIndex] = nil
		r.releaseIndex++
		if r.releaseIndex == len(r.graph().Outputs) {
			r.close()
		} else {
			s.phase = "row-total"
		}
	}
	return nil
}
func (r *rowSession) close() {
	if r.spool != "" {
		os.RemoveAll(r.spool)
		r.spool = ""
	}
	r.inputs = nil
	r.current = nil
	r.probe = nil
	r.totals = nil
	r.request = nil
	r.s.close()
}
