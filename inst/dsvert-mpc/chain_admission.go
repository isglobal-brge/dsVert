package main

// Joint admission with three or more owners on the keyed chain (multi-owner
// specification, draft 1, steps 1-9). One chain per counting owner L ends at
// L; every other owner is a key holder with its own admission lane, on which
// it multiplies by beta*m instead of m. The lanes and one slot of ones share
// each row's slots: slot j < lanes*rows carries lane j/rows and row j%rows,
// and the last slot is the slot of ones. L adds an independent fresh mask to
// every lane of every count through that slot, so the check twins follow.
// The client decrypts only masked values. Each key holder verifies its lane
// after L's masks arrive, and every owner requires every key holder to report
// the same counts. No count, beta or mask ever reaches the client.
import (
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
)

type chainAdmissionSpec struct {
	Root   string
	Counts []string
}

type chainAdmissionState struct {
	lane     int        // own admission lane (1..K) of a key holder; 0 at the counting owner
	moduli   []uint64   // plaintext CRT moduli, kept after the chain's keys are dropped
	beta     *big.Int   // key holder only: residues are its per-lane secrets, never sent
	masks    []*big.Int // counting owner only: one fresh uniform mask per released total
	masked   [][]uint64 // key holder only: (M, M') residues per count from the client
	sent     map[string]bool
	reports  map[string][]int
	counts   []int
	settings crossAdmission
	decision *crossDecision
	peers    map[string]crossDecision
	rule     string
	done     bool
	admitted bool
	eligible int
}

// Two CRT lanes below 2^31 at least: a count changed without beta passes with
// probability below 2^-40 at every honest key holder.
var admissionFloor = new(big.Int).Lsh(big.NewInt(1), 40)

func admissionTotal(label string, lane int) string { return label + "/" + strconv.Itoa(lane) }

func validateChainAdmission(spec chainSpec, members []string) error {
	p := spec.Admission
	lanes := len(spec.Route)
	if p == nil || p.Root == "" || spec.Root != "" || lanes < 3 || len(members) != lanes || spec.Row != nil ||
		spec.Maximum != "1" || spec.Fraction != 0 || len(p.Counts) == 0 || len(spec.Totals) != lanes*len(p.Counts) ||
		spec.Rows < 1 || int64(spec.Rows) > (int64(1)<<36)/int64(lanes) {
		return errors.New("Invalid multi-owner admission plan")
	}
	seen := map[string]bool{}
	for i, label := range p.Counts {
		if label == "" || seen[label] || (label == "eligible" && i != 0) {
			return errors.New("Invalid admission count label")
		}
		seen[label] = true
		for lane := 0; lane < lanes; lane++ {
			if spec.Totals[i*lanes+lane] != admissionTotal(label, lane) {
				return errors.New("Admission counts and totals do not match")
			}
		}
	}
	for _, factor := range spec.Factors {
		if factor != "admission" {
			return errors.New("Invalid admission factor")
		}
	}
	return nil
}

func newChainAdmission(s *chainSession, a crossAdmission) (*chainAdmissionState, error) {
	d := &chainAdmissionState{settings: a, sent: map[string]bool{}, reports: map[string][]int{}}
	modulus := big.NewInt(1)
	for _, par := range s.profile.Params {
		d.moduli = append(d.moduli, par.PlaintextModulus())
		modulus.Mul(modulus, new(big.Int).SetUint64(par.PlaintextModulus()))
	}
	if modulus.Cmp(new(big.Int).Lsh(admissionFloor, 1)) <= 0 || len(d.moduli) < 2 {
		return nil, errors.New("Admission lanes do not reach the soundness floor")
	}
	for i, key := range s.spec.Route[:len(s.spec.Route)-1] {
		if key != s.f.self.Body.Key {
			continue
		}
		d.lane = i + 1
		// A fresh secret, non-zero modulo every lane, that this owner sends to nobody.
		for d.beta == nil {
			b, err := rand.Int(rand.Reader, modulus)
			if err != nil {
				return nil, err
			}
			zero := false
			for _, t := range d.moduli {
				zero = zero || new(big.Int).Mod(b, new(big.Int).SetUint64(t)).Sign() == 0
			}
			if !zero {
				d.beta = b
			}
		}
	}
	return d, nil
}

func (d *chainAdmissionState) clear() {
	if d.beta != nil {
		d.beta.SetInt64(0)
	}
	for _, m := range d.masks {
		m.SetInt64(0)
	}
	d.beta, d.masks, d.masked = nil, nil, nil
}

func (d *chainAdmissionState) modulus() *big.Int {
	m := big.NewInt(1)
	for _, t := range d.moduli {
		m.Mul(m, new(big.Int).SetUint64(t))
	}
	return m
}

// admissionLane returns the lane of a slot, or -1 for the slot of ones.
func (s *chainSession) admissionLane(slot int) int {
	if slot >= len(s.spec.Route)*s.spec.Rows {
		return -1
	}
	return slot / s.spec.Rows
}

// A key holder's local factor is its 0/1 eligibility on every lane and 1 in the
// slot of ones; on its own lane the native worker replaces m by beta*m.
func (s *chainSession) admissionFactor(values []*big.Int, block int) ([]*big.Int, error) {
	n := s.profile.Params[0].N()
	out := make([]*big.Int, len(values))
	for i, v := range values {
		lane := s.admissionLane(block*n + i)
		if v.Sign() < 0 || v.Cmp(big.NewInt(1)) > 0 || (lane < 0 && v.Sign() == 0) || s.adm.lane == 0 {
			return nil, errors.New("Admission factors are local 0/1 indicators")
		}
		out[i] = v
		if lane == s.adm.lane && v.Sign() > 0 {
			out[i] = new(big.Int).Set(s.adm.beta)
		}
	}
	return out, nil
}

// The counting owner's weights are 0/1 indicators; the slot of ones receives
// only its fresh masks, one per released total.
func (s *chainSession) admissionWeights(weights [][]*big.Int, block int) ([][]*big.Int, error) {
	if s.adm.lane != 0 {
		return nil, errors.New("Only the counting owner applies admission weights")
	}
	if s.adm.masks == nil {
		modulus := s.adm.modulus()
		s.adm.masks = make([]*big.Int, len(s.spec.Totals))
		for i := range s.adm.masks {
			r, err := rand.Int(rand.Reader, modulus)
			if err != nil {
				return nil, err
			}
			s.adm.masks[i] = r
		}
	}
	n := s.profile.Params[0].N()
	out := make([][]*big.Int, len(weights))
	for o, w := range weights {
		out[o] = make([]*big.Int, len(w))
		for i, v := range w {
			if v.Sign() < 0 || v.Cmp(big.NewInt(1)) > 0 {
				return nil, errors.New("Admission weights are local 0/1 indicators")
			}
			out[o][i] = v
			if s.admissionLane(block*n+i) < 0 {
				if v.Sign() != 0 {
					return nil, errors.New("The slot of ones carries only the admission masks")
				}
				out[o][i] = s.adm.masks[o]
			}
		}
	}
	return out, nil
}

func (s *chainSession) holderLane(peer string) int {
	for i, key := range s.spec.Route[:len(s.spec.Route)-1] {
		if key == peer {
			return i + 1
		}
	}
	return 0
}

func (s *chainSession) maskWidth() int { return 2 * ((s.adm.modulus().BitLen() + 7) / 8) }

// Step 5: the client relays (M, M') of this key holder's lane for every count.
// The acknowledgement goes to the counting owner, which only then sends masks.
func (s *chainSession) admissionValues(residues [][]uint64) (map[string]string, error) {
	d := s.adm
	if d == nil || s.phase != "admission" || d.lane == 0 || d.masked != nil || len(residues) != 2*len(s.spec.Admission.Counts) {
		return nil, errors.New("Unexpected admission values")
	}
	masked := make([][]uint64, len(residues))
	for i, r := range residues {
		if len(r) != len(d.moduli) {
			return nil, errors.New("Invalid admission lane count")
		}
		for l, x := range r {
			if x >= d.moduli[l] {
				return nil, errors.New("Invalid admission residue")
			}
		}
		masked[i] = append([]uint64(nil), r...)
	}
	last := s.spec.Route[len(s.spec.Route)-1]
	message, err := s.seal(last, "admission/values", true)
	if err != nil {
		return nil, err
	}
	d.masked = masked
	s.phase = "admission-values"
	return map[string]string{last: message}, nil
}

// Step 6, counting owner: masks (r, r') of one key holder's lane, sent to it
// only after it acknowledged its values.
func (s *chainSession) admissionMasks(peer, message string) (map[string]string, error) {
	d := s.adm
	lane := s.holderLane(peer)
	if d == nil || s.phase != "admission" || d.lane != 0 || d.masks == nil || d.sent[peer] || lane == 0 {
		return nil, errors.New("Unexpected admission mask request")
	}
	var received bool
	if err := s.open(peer, "admission/values", message, &received); err != nil {
		return nil, err
	}
	if !received {
		return nil, errors.New("The key holder did not receive its admission values")
	}
	lanes, width := len(s.spec.Route), s.maskWidth()
	encoded := make([]string, 0, 2*len(s.spec.Admission.Counts))
	for i := range s.spec.Admission.Counts {
		for _, o := range []int{i * lanes, i*lanes + lane} {
			encoded = append(encoded, fmt.Sprintf("%0*x", width, d.masks[o]))
		}
	}
	out, err := s.seal(peer, "admission/masks", encoded)
	if err != nil {
		return nil, err
	}
	d.sent[peer] = true
	return map[string]string{peer: out}, nil
}

func (s *chainSession) admissionIncident(reason string) error {
	err := s.record(reason)
	s.close()
	if err != nil {
		return err
	}
	return errors.New("Admission verification failed; the owners of this chain are locked")
}

// Step 6, key holder: beta*(M - r) = M' - r' on every lane of every count; the
// count is M - r. A changed M, M' or r fails here. Step 7: report to everyone.
func (s *chainSession) admissionVerify(message string) (map[string]string, error) {
	d := s.adm
	if d == nil || s.phase != "admission-values" || d.lane == 0 || d.masked == nil {
		return nil, errors.New("Unexpected admission masks")
	}
	var encoded []string
	if err := s.open(s.spec.Route[len(s.spec.Route)-1], "admission/masks", message, &encoded); err != nil {
		return nil, err
	}
	counts := s.spec.Admission.Counts
	modulus, width := d.modulus(), s.maskWidth()
	if len(encoded) != 2*len(counts) {
		return nil, errors.New("Incomplete admission masks")
	}
	masks := make([]*big.Int, len(encoded))
	for i, v := range encoded {
		r, ok := new(big.Int).SetString(v, 16)
		if !ok || len(v) != width || r.Sign() < 0 || r.Cmp(modulus) >= 0 || fmt.Sprintf("%0*x", width, r) != v {
			return nil, errors.New("Invalid admission mask encoding")
		}
		masks[i] = r
	}
	values := make([]int, len(counts))
	for i := range counts {
		count := new(big.Int)
		step := big.NewInt(1)
		for l, t := range d.moduli {
			q := new(big.Int).SetUint64(t)
			value := new(big.Int).SetUint64(d.masked[2*i][l])
			value.Sub(value, masks[2*i]).Mod(value, q)
			tag := new(big.Int).SetUint64(d.masked[2*i+1][l])
			tag.Sub(tag, masks[2*i+1]).Mod(tag, q)
			if new(big.Int).Mod(new(big.Int).Mul(value, d.beta), q).Cmp(tag) != 0 {
				return nil, s.admissionIncident("admission verification failed")
			}
			// Garner's reconstruction of M - r from its residues.
			delta := new(big.Int).Sub(value, new(big.Int).Mod(count, q))
			delta.Mod(delta, q).Mul(delta, new(big.Int).ModInverse(new(big.Int).Mod(step, q), q)).Mod(delta, q)
			count.Add(count, delta.Mul(delta, step))
			step.Mul(step, q)
		}
		if count.Cmp(big.NewInt(int64(s.spec.Rows))) > 0 {
			return nil, s.admissionIncident("admission count outside the aligned cohort")
		}
		values[i] = int(count.Int64())
	}
	d.reports[s.f.self.Body.Key] = values
	s.phase = "admission-verified"
	out, err := s.broadcast("admission/counts", admissionText(values))
	if err != nil {
		return nil, err
	}
	return out, s.admissionComplete()
}

func admissionText(counts []int) []string {
	text := make([]string, len(counts))
	for i, n := range counts {
		text[i] = fmt.Sprintf("%020d", n)
	}
	return text
}

// Step 7: counts reported by another key holder, accepted once per holder.
func (s *chainSession) admissionCounts(peer, message string) error {
	d := s.adm
	if d == nil || (s.phase != "admission" && s.phase != "admission-values" && s.phase != "admission-verified") ||
		s.holderLane(peer) == 0 || peer == s.f.self.Body.Key || d.reports[peer] != nil || (d.lane == 0 && !d.sent[peer]) {
		return errors.New("Unexpected admission counts")
	}
	var encoded []string
	if err := s.open(peer, "admission/counts", message, &encoded); err != nil {
		return err
	}
	if len(encoded) != len(s.spec.Admission.Counts) {
		return errors.New("Incomplete admission counts")
	}
	values := make([]int, len(encoded))
	for i, v := range encoded {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil || len(v) != 20 || fmt.Sprintf("%020d", n) != v || n > uint64(s.spec.Rows) {
			return errors.New("Invalid admission count encoding")
		}
		values[i] = int(n)
	}
	d.reports[peer] = values
	return s.admissionComplete()
}

func (s *chainSession) admissionComplete() error {
	d := s.adm
	holders := s.spec.Route[:len(s.spec.Route)-1]
	if len(d.reports) < len(holders) || (d.lane > 0 && s.phase != "admission-verified") {
		return nil
	}
	ref := d.reports[holders[0]]
	for _, key := range holders[1:] {
		for i, n := range d.reports[key] {
			if n != ref[i] {
				// A key holder that reports another count is caught by the others.
				err := s.record("owners reported different admission counts")
				s.close()
				if err != nil {
					return err
				}
				return errors.New("Owners reported different admission counts; the owners of this chain are locked")
			}
		}
	}
	d.counts = append([]int(nil), ref...)
	d.masked = nil
	s.phase = "admission-complete"
	return nil
}

func sameMembers(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]bool{}
	for _, key := range a {
		seen[key] = true
	}
	for _, key := range b {
		if !seen[key] {
			return false
		}
	}
	return true
}

// Step 8: dsBase's rules on the agreed counts of every chain of the model,
// with this owner's current and pinned thresholds. The first chain counts N.
func (s *chainSession) admissionDecide(others []*chainSession, current crossAdmission) (map[string]string, error) {
	d := s.adm
	if d == nil || s.phase != "admission-complete" || d.decision != nil || s.spec.Admission.Counts[0] != "eligible" {
		return nil, errors.New("Complete every admission chain before applying disclosure rules")
	}
	if current.Subset < 1 || current.Tab < 0 || current.GLM <= 0 || current.GLM >= 1 || math.IsNaN(current.GLM) || current.Columns < 1 {
		return nil, errors.New("Invalid disclosure settings")
	}
	subset, tab, glm := current.Subset, current.Tab, current.GLM
	n := d.counts[0]
	levels := []int{}
	seen := map[*chainSession]bool{}
	for _, j := range append([]*chainSession{s}, others...) {
		if j == nil || seen[j] || j.adm == nil || j.phase != "admission-complete" || j.f != s.f ||
			j.spec.Admission.Root != s.spec.Admission.Root || j.spec.Alignment != s.spec.Alignment || j.spec.Rows != s.spec.Rows ||
			!sameMembers(j.members, s.members) {
			return nil, errors.New("Complete every admission chain before applying disclosure rules")
		}
		seen[j] = true
		subset, tab, glm = max(subset, j.adm.settings.Subset), max(tab, j.adm.settings.Tab), math.Min(glm, j.adm.settings.GLM)
		for i, label := range j.spec.Admission.Counts {
			if label == "eligible" {
				if j.adm.counts[i] != n {
					return nil, errors.New("Admission chains disagree on the joint cohort")
				}
				continue
			}
			levels = append(levels, j.adm.counts[i])
		}
	}
	rule := ""
	if n < subset {
		rule = "nfilter.subset"
	}
	for _, count := range levels {
		if rule == "" && count > 0 && count < tab {
			rule = "nfilter.tab"
		}
	}
	if rule == "" && float64(current.Columns) > glm*float64(n) {
		rule = "nfilter.glm"
	}
	d.decision = &crossDecision{Rule: fmt.Sprintf("%-32s", rule), Rows: fmt.Sprintf("%020d", n), Columns: fmt.Sprintf("%020d", current.Columns)}
	d.peers = map[string]crossDecision{}
	d.eligible = n
	return s.broadcast("admission/decision", d.decision)
}

// Any owner's refusal ends the plan; every owner must agree on N and the columns.
func (s *chainSession) admissionConfirm(peer, message string) error {
	d := s.adm
	if d == nil || d.decision == nil || d.done || peer == s.f.self.Body.Key || !s.contains(peer) {
		return errors.New("Unexpected admission decision")
	}
	if _, ok := d.peers[peer]; ok {
		return errors.New("Unexpected admission decision")
	}
	var decision crossDecision
	if err := s.open(peer, "admission/decision", message, &decision); err != nil {
		return err
	}
	rule := strings.TrimSpace(decision.Rule)
	if decision.Rows != d.decision.Rows || decision.Columns != d.decision.Columns || len(decision.Rule) != 32 {
		return errors.New("Owners disagree on the admitted model")
	}
	if rule != "" && rule != "nfilter.subset" && rule != "nfilter.tab" && rule != "nfilter.glm" {
		return errors.New("Invalid peer admission decision")
	}
	d.peers[peer] = decision
	if len(d.peers) < len(s.members)-1 {
		return nil
	}
	d.rule = strings.TrimSpace(d.decision.Rule)
	for _, key := range s.members {
		if d.rule == "" && key != s.f.self.Body.Key {
			d.rule = strings.TrimSpace(d.peers[key].Rule)
		}
	}
	d.done = true
	d.admitted = d.rule == ""
	return nil
}

// A joint-admitted chain of the model must run on the cohort that every owner
// of the plan admitted, with the agreed N and parameter count.
func (s *chainSession) grants(f *federation, spec chainSpec, members []string, a crossAdmission) bool {
	d := s.adm
	return d != nil && d.done && d.admitted && s.f == f && s.spec.Admission.Root == spec.Root && s.spec.Alignment == spec.Alignment &&
		s.spec.Rows == spec.Rows && d.eligible == a.Eligible && d.decision.Columns == fmt.Sprintf("%020d", a.Columns) &&
		sameMembers(s.members, members)
}
