package main

// Draft-3 admission is a separate, authenticated phase. Its plaintext fields
// never use the signed statistical decoder, and its counts stay server-side.
import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"

	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
)

func validateAdmissionSpec(p crossSpec) error {
	if p.Stage != "joint-admission" || p.Root == "" || p.Fraction != 0 || p.Maximum != "1" || p.Norm != strconv.Itoa(p.Rows) ||
		len(p.Counts) == 0 || p.Counts[0] != "eligible" || len(p.Inputs) != 2*len(p.Counts) || len(p.Totals) != 2*len(p.Counts) {
		return errors.New("Invalid joint-admission plan")
	}
	seen := map[string]bool{}
	for i, name := range p.Counts {
		if name == "" || seen[name] {
			return errors.New("Invalid admission count label")
		}
		seen[name] = true
		for tag := 0; tag < 2; tag++ {
			label := name
			if tag == 1 {
				label += ":beta"
			}
			index := 2*i + tag
			if p.Inputs[index] != label || p.Totals[index].Name != label || len(p.Totals[index].Weights) != len(p.Inputs) {
				return errors.New("Admission inputs and totals do not match")
			}
			for k, w := range p.Totals[index].Weights {
				if (k == index && w != "eligible") || (k != index && w != "") {
					return errors.New("Invalid eligibility multiplier")
				}
			}
		}
	}
	return nil
}

func (s *crossSession) plaintextModulus() *big.Int {
	m := big.NewInt(1)
	for _, p := range s.profile.Params {
		m.Mul(m, new(big.Int).SetUint64(p.PlaintextModulus()))
	}
	return m
}

func (s *crossSession) addAdmissionUnit(u xsum.Upload) error {
	if !s.spec.Admission || s.count < s.uploads()-2 || s.count >= s.uploads() {
		return errors.New("Unexpected admission unit")
	}
	if s.masks == nil {
		// Two independent masks per count: r for the count and r' for its check copy. With one shared mask the client
		// would see M = c + r and M' = beta*M and could recover beta = M'/M, then forge counts that pass the check.
		s.masks = make([]*big.Int, 2*len(s.spec.Counts))
		modulus := s.plaintextModulus()
		for i := range s.masks {
			var err error
			s.masks[i], err = rand.Int(rand.Reader, modulus)
			if err != nil {
				return err
			}
		}
	}
	// The first unit upload encrypts 1: total 2c receives r_c and total 2c+1 (beta times the count) receives the
	// independent r'_c. The second unit upload is kept in the wire format but carries no weight.
	tag := s.count - (s.uploads() - 2)
	w := make([][]*big.Int, len(s.spec.Totals))
	for i := range w {
		x := new(big.Int)
		if tag == 0 {
			x.Set(s.masks[i])
		}
		w[i] = []*big.Int{x}
	}
	if err := s.batch.Add(u, w); err != nil {
		return err
	}
	s.count++
	return nil
}

func (s *crossSession) verifyAdmission(residues [][]uint64) (string, error) {
	if !s.spec.Admission || s.phase != "admission" || s.owner == nil || len(residues) != len(s.spec.Totals) {
		return "", errors.New("Unexpected admission return")
	}
	// The pair is checked after the evaluator's masks arrive (unmaskAdmission): the masked values alone cannot be
	// checked without revealing beta to the client.
	for _, r := range residues {
		if len(r) != len(s.profile.Params) {
			return "", errors.New("invalid admission lane count")
		}
	}
	s.masked = residues
	message, err := s.seal("admission-verified", true)
	if err == nil {
		s.phase = "admission-mask"
	}
	return message, err
}

func (s *crossSession) revealAdmission(message string) (string, error) {
	if !s.spec.Admission || s.phase != "admission" || s.evaluator == nil || len(s.masks) != 2*len(s.spec.Counts) {
		return "", errors.New("Unexpected admission mask request")
	}
	var verified bool
	if err := s.open("admission-verified", message, &verified); err != nil {
		return "", err
	}
	if !verified {
		return "", errors.New("Admission return was not verified")
	}
	width := 2 * ((s.plaintextModulus().BitLen() + 7) / 8)
	encoded := make([]string, len(s.masks))
	for i, x := range s.masks {
		encoded[i] = fmt.Sprintf("%0*x", width, x)
	}
	out, err := s.seal("admission-masks", encoded)
	if err == nil {
		s.phase = "admission-counts"
	}
	return out, err
}

func (s *crossSession) unmaskAdmission(message string) (string, error) {
	if !s.spec.Admission || s.phase != "admission-mask" || s.owner == nil {
		return "", errors.New("Unexpected admission masks")
	}
	var encoded []string
	if err := s.open("admission-masks", message, &encoded); err != nil {
		return "", err
	}
	if len(encoded) != len(s.masked) || len(encoded) != 2*len(s.spec.Counts) {
		return "", errors.New("Incomplete admission masks")
	}
	modulus := s.plaintextModulus()
	width := 2 * ((modulus.BitLen() + 7) / 8)
	unmasked := make([][]uint64, len(encoded))
	for i, v := range encoded {
		r, ok := new(big.Int).SetString(v, 16)
		if !ok || len(v) != width || r.Sign() < 0 || r.Cmp(modulus) >= 0 || fmt.Sprintf("%0*x", width, r) != v {
			return "", errors.New("Invalid admission mask encoding")
		}
		unmasked[i] = make([]uint64, len(s.profile.Params))
		for lane, p := range s.profile.Params {
			t := p.PlaintextModulus()
			mask := new(big.Int).Mod(r, new(big.Int).SetUint64(t)).Uint64()
			unmasked[i][lane] = (s.masked[i][lane] + t - mask) % t
		}
	}
	values, tags := make([][]uint64, len(s.spec.Counts)), make([][]uint64, len(s.spec.Counts))
	for i := range values {
		values[i], tags[i] = unmasked[2*i], unmasked[2*i+1]
	}
	if err := s.owner.VerifyAdmission(values, tags); err != nil {
		if recordErr := s.incident(); recordErr != nil {
			return "", recordErr
		}
		return "", errors.New("Admission verification failed; this server pair is locked")
	}
	counts := make([]int, len(values))
	text := make([]string, len(values))
	for i, residues := range values {
		count, err := xsum.Reconstruct(s.profile, residues, big.NewInt(int64(s.spec.Rows)))
		if err != nil || count.Sign() < 0 {
			return "", errors.New("Admission count is outside the aligned cohort")
		}
		counts[i] = int(count.Int64())
		text[i] = fmt.Sprintf("%020d", counts[i])
	}
	s.counts = counts
	out, err := s.seal("admission-counts", text)
	if err == nil {
		s.phase = "admission-received"
	}
	return out, err
}

func (s *crossSession) receiveAdmission(message string) error {
	if !s.spec.Admission || s.phase != "admission-counts" || s.evaluator == nil {
		return errors.New("Unexpected admission counts")
	}
	var encoded []string
	if err := s.open("admission-counts", message, &encoded); err != nil {
		return err
	}
	if len(encoded) != len(s.spec.Counts) {
		return errors.New("Incomplete admission counts")
	}
	counts := make([]int, len(encoded))
	for i, v := range encoded {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil || len(v) != 20 || fmt.Sprintf("%020d", n) != v || n > uint64(s.spec.Rows) {
			return errors.New("Invalid admission count encoding")
		}
		counts[i] = int(n)
	}
	s.counts = counts
	s.phase = "admission-received"
	return nil
}

func (s *crossSession) countDigest() string {
	bytes := make([]byte, 8*len(s.counts))
	for i, n := range s.counts {
		binary.BigEndian.PutUint64(bytes[8*i:], uint64(n))
	}
	digest := sha256.Sum256(bytes)
	return hex.EncodeToString(digest[:])
}

func (s *crossSession) finishAdmission() (string, error) {
	if !s.spec.Admission || s.phase != "admission-received" || len(s.counts) != len(s.spec.Counts) {
		return "", errors.New("Admission counts are not complete")
	}
	message, err := s.seal("admission-complete", s.countDigest())
	if err == nil {
		s.phase = "admission-complete"
	}
	return message, err
}

func (s *crossSession) acknowledgeAdmission(message string) error {
	if !s.spec.Admission || s.phase != "admission-complete" {
		return errors.New("Unexpected admission acknowledgement")
	}
	var digest string
	if err := s.open("admission-complete", message, &digest); err != nil {
		return err
	}
	if digest != s.countDigest() {
		return errors.New("Admission counts disagree")
	}
	return s.complete()
}

type crossDecision struct{ Rule, Rows, Columns string }

// Each worker checks both directional count sets against its own current and
// pinned thresholds. This response is sealed; the client sees no count here.
func (s *crossSession) decideAdmission(other *crossSession, current crossAdmission) (string, error) {
	if other == nil || s == other || !s.spec.Admission || !other.spec.Admission || s.phase != "closed" || other.phase != "closed" ||
		s.f != other.f || s.spec.Model != other.spec.Model || s.spec.Root != other.spec.Root || s.spec.Alignment != other.spec.Alignment ||
		s.spec.Owner != other.spec.Evaluator || s.spec.Evaluator != other.spec.Owner ||
		len(s.counts) == 0 || len(other.counts) == 0 || s.counts[0] != other.counts[0] || s.decision != nil {
		return "", errors.New("Complete both admission directions before applying disclosure rules")
	}
	if current.Subset < 1 || current.Tab < 0 || current.GLM <= 0 || current.GLM >= 1 || math.IsNaN(current.GLM) || current.Columns < 1 {
		return "", errors.New("Invalid disclosure settings")
	}
	subset := max(current.Subset, s.admission.Subset, other.admission.Subset)
	tab := max(current.Tab, s.admission.Tab, other.admission.Tab)
	glm := math.Min(current.GLM, math.Min(s.admission.GLM, other.admission.GLM))
	n := s.counts[0]
	rule := ""
	if n < subset {
		rule = "nfilter.subset"
	}
	if rule == "" {
		for _, job := range []*crossSession{s, other} {
			for _, count := range job.counts[1:] {
				if count > 0 && count < tab {
					rule = "nfilter.tab"
				}
			}
		}
	}
	if rule == "" && float64(current.Columns) > glm*float64(n) {
		rule = "nfilter.glm"
	}
	s.decision = &crossDecision{Rule: fmt.Sprintf("%-32s", rule), Rows: fmt.Sprintf("%020d", n), Columns: fmt.Sprintf("%020d", current.Columns)}
	return s.seal("admission-decision", s.decision)
}

func (s *crossSession) confirmAdmission(message string) (string, error) {
	if s.decision == nil || s.admitted {
		return "", errors.New("Unexpected admission decision")
	}
	var peer crossDecision
	if err := s.open("admission-decision", message, &peer); err != nil {
		return "", err
	}
	if peer.Rows != s.decision.Rows || peer.Columns != s.decision.Columns || len(peer.Rule) != 32 {
		return "", errors.New("Owners disagree on the admitted model")
	}
	rule := strings.TrimSpace(s.decision.Rule)
	peerRule := strings.TrimSpace(peer.Rule)
	if peerRule != "" && peerRule != "nfilter.subset" && peerRule != "nfilter.tab" && peerRule != "nfilter.glm" {
		return "", errors.New("Invalid peer admission decision")
	}
	if rule == "" {
		rule = peerRule
	}
	s.admitted = rule == ""
	return rule, nil
}
