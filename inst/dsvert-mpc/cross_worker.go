package main

// Only the R model endpoint can supply local vectors/admission. All remote
// packets still pass through the authenticated cross-session state machine.
import (
	"encoding/binary"
	"errors"
	"math"
	"math/big"
	"math/bits"
	"strconv"
	"strings"

	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
)

type crossJob struct {
	session *crossSession
	input   []string
	output  string
	block   int
}

var crossJobs = map[string]*crossJob{}

const crossBlock = 131072

func crossIntegers(data []byte, fraction int) ([]*big.Int, error) {
	if len(data)%8 != 0 {
		return nil, errors.New("Invalid local numeric frame")
	}
	out := make([]*big.Int, len(data)/8)
	for i := range out {
		value := math.Float64frombits(binary.LittleEndian.Uint64(data[8*i : 8*i+8]))
		var err error
		out[i], err = xsum.Quantize(value, fraction)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func crossPublicParts(p xsum.Parts) map[string][][]string {
	convert := func(v [][]*big.Int) [][]string {
		out := make([][]string, len(v))
		for i := range v {
			for _, x := range v[i] {
				out[i] = append(out[i], x.String())
			}
		}
		return out
	}
	return map[string][][]string{"main": convert(p.Main), "check": convert(p.Check)}
}

// crossPublicMultipliers writes the check multipliers of a release as decimal
// text. As numbers they reach the R client as doubles, and R's default
// conversion of a double to text is scientific notation for some integers
// (lossy from 10^15), which the client's integer parser refuses.
func crossPublicMultipliers(alpha []uint64) []string {
	out := make([]string, len(alpha))
	for i, a := range alpha {
		out[i] = strconv.FormatUint(a, 10)
	}
	return out
}
func crossPublicProfile(s *crossSession) map[string]interface{} {
	q, t, scale, radius := []string{}, []string{}, []string{}, []string{}
	widths, polynomialBytes := []int{}, []int{}
	parameters := []map[string]interface{}{}
	for _, p := range s.profile.Params {
		parameters = append(parameters, xsum.StandardRecord(p))
		q = append(q, p.RingQ().ModulusAtLevel[p.MaxLevel()].String())
		t = append(t, strconv.FormatUint(p.PlaintextModulus(), 10))
		scale = append(scale, strconv.FormatUint(p.DefaultScale().Uint64(), 10))
		widths = append(widths, bits.Len64(p.PlaintextModulus()))
		size := 0
		for _, prime := range p.Q() {
			size += p.N() * bits.Len64(prime-1) / 8
		}
		polynomialBytes = append(polynomialBytes, size)
	}
	for _, r := range s.plan.Radius {
		radius = append(radius, r.String())
	}
	return map[string]interface{}{"parameters": parameters, "q": q, "t": t, "scale": scale, "bound": s.bound.String(), "fraction": s.spec.Fraction, "outputs": len(s.spec.Totals), "n": s.profile.Params[0].N(), "inputs": len(s.spec.Inputs), "packing": s.spec.Packing, "blocks": s.blocks(), "uploads": s.uploads(), "admission": s.spec.Admission, "direct": s.spec.Direct, "noise_radius": radius, "plaintext_bits": widths, "polynomial_bytes": polynomialBytes}
}
func (s *crossSession) keyPart(lane int) (string, error) {
	if s.phase != "keys" || s.f.self.Body.Key != s.spec.Owner || lane != s.keyCount {
		return "", errors.New("Unexpected key lane")
	}
	if s.owner == nil {
		o, err := xsum.NewOwner(s.profile, s.digest, s.spec.Owner)
		if err != nil {
			return "", err
		}
		s.owner = o
	}
	k, err := s.owner.Key(lane, !s.spec.Direct)
	if err != nil {
		return "", err
	}
	message, err := s.seal("key/"+strconv.Itoa(lane), k)
	if err == nil {
		s.keyCount++
		if s.keyCount == len(s.profile.Params) {
			s.phase = "inputs"
		}
	}
	return message, err
}
func (s *crossSession) acceptKeyPart(lane int, message string) error {
	if s.phase != "keys" || s.f.self.Body.Key != s.spec.Evaluator || lane != s.keyCount {
		return errors.New("Unexpected key lane")
	}
	var k xsum.KeyLane
	if err := s.open("key/"+strconv.Itoa(lane), message, &k); err != nil {
		return err
	}
	s.keyParts = append(s.keyParts, k)
	s.keyCount++
	if s.keyCount == len(s.profile.Params) {
		e, err := xsum.NewEvaluator(s.profile, s.digest, s.spec.Owner, s.keyParts)
		if err != nil {
			return err
		}
		s.keyParts = nil
		s.evaluator = e
		s.batch, err = e.BeginPacked(len(s.spec.Totals), max(1, s.spec.Packing))
		if err != nil {
			return err
		}
		s.phase = "inputs"
	}
	return nil
}
func handleCross() {
	if !commandSessionActive {
		mpcFatalError("Cross sums require a private worker session")
	}
	var in struct {
		Action, Session, Job, Message, Value, OtherJob string
		Spec                                           crossSpec
		Admission                                      crossAdmission
		Number                                         int
		Block                                          int
		Values                                         []byte
		Weights                                        map[string][]byte
		Valid                                          bool
		Residues                                       [][]uint64
		Rows, Inputs, Outputs, Fraction, Terms         int
	}
	mpcReadInput(&in)
	if in.Action == "layout" {
		layout, err := chooseCrossPacking(in.Rows, in.Inputs, in.Outputs, in.Fraction, in.Terms)
		if err != nil {
			mpcFatalError(err.Error())
		}
		mpcWriteOutput(layout)
		return
	}
	j := crossJobs[in.Job]
	if in.Action == "begin" {
		if j != nil {
			mpcFatalError("Use a fresh cross-sum job")
		}
		s, err := newCrossSession(federations[in.Session], in.Spec, in.Admission)
		if err != nil {
			if errors.Is(err, errCrossPending) {
				mpcWriteOutput(map[string]bool{"pending": true})
				return
			}
			mpcFatalError(err.Error())
		}
		block := crossBlock
		if in.Block == 8*crossBlock || in.Block == 64*crossBlock {
			block = in.Block
		}
		j = &crossJob{session: s, block: block}
		crossJobs[in.Job] = j
	} else if j == nil {
		mpcFatalError("The model worker state was lost; restart the fit")
	}
	s := j.session
	out := map[string]interface{}{"ok": true}
	var err error
	message := ""
	if in.Action != "put" && in.Action != "get" {
		message = in.Message
		if len(j.input) > 0 {
			message = strings.Join(j.input, "") + message
		}
		j.input = nil
		j.output = ""
	}
	quantize := func(v []byte) []*big.Int {
		r, err := crossIntegers(v, s.spec.Fraction)
		if err != nil {
			mpcFatalError(err.Error())
		}
		return r
	}
	switch in.Action {
	case "begin":
		message, err = s.agreement()
		out["profile"] = crossPublicProfile(s)
	case "put":
		if in.Number != len(j.input)+1 || len(in.Value) > 8*crossBlock {
			mpcFatalError("Invalid cross-sum transfer block")
		}
		j.input = append(j.input, in.Value)
	case "get":
		start := (in.Number - 1) * j.block
		if start < 0 || start >= len(j.output) {
			mpcFatalError("Invalid cross-sum output block")
		}
		out["value"] = j.output[start:min(start+j.block, len(j.output))]
	case "confirm":
		err = s.confirm(message)
		message = ""
	case "keys":
		message, err = s.keyPart(in.Number)
	case "accept-keys":
		err = s.acceptKeyPart(in.Number, message)
		message = ""
	case "upload":
		message, err = s.upload(quantize(in.Values))
	case "add":
		w := map[string][]*big.Int{}
		for k, v := range in.Weights {
			w[k] = quantize(v)
		}
		err = s.add(message, w)
		message = ""
	case "finish":
		var p xsum.Parts
		message, p, err = s.finish()
		out["parts"] = crossPublicParts(p)
	case "share":
		var p xsum.Parts
		var a []uint64
		p, a, err = s.share(message)
		message = ""
		out["parts"] = crossPublicParts(p)
		out["alpha"] = crossPublicMultipliers(a)
	case "checked":
		message, err = s.checked(in.Valid)
	case "ack":
		err = s.acknowledge(message)
		message = ""
	case "verify-counts":
		message, err = s.verifyAdmission(in.Residues)
	case "reveal-counts":
		message, err = s.revealAdmission(message)
	case "unmask-counts":
		message, err = s.unmaskAdmission(message)
		out["counts"] = s.counts // private worker-to-R result, stripped by the endpoint
	case "receive-counts":
		err = s.receiveAdmission(message)
		message = ""
		out["counts"] = s.counts
	case "finish-counts":
		message, err = s.finishAdmission()
	case "ack-counts":
		err = s.acknowledgeAdmission(message)
		message = ""
	case "admit":
		var other *crossSession
		if job := crossJobs[in.OtherJob]; job != nil {
			other = job.session
		}
		message, err = s.decideAdmission(other, in.Admission)
	case "confirm-admission":
		var rule string
		rule, err = s.confirmAdmission(message)
		message = ""
		out["rule"] = rule
		out["admitted"] = s.admitted
	case "close":
		s.close()
		delete(crossJobs, in.Job)
		message = ""
	default:
		err = errors.New("Unknown cross-sum operation")
	}
	if err != nil {
		mpcFatalError(err.Error())
	}
	if s.phase == "closed" {
		j.input, j.output = nil, ""
	}
	if message != "" {
		if len(message) <= j.block {
			out["message"] = message
		} else {
			j.output = message
			out["blocks"] = (len(message)-1)/j.block + 1
		}
	}
	mpcWriteOutput(out)
}
