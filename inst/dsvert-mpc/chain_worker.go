package main

import (
	"errors"
	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"math/big"
	"strconv"
	"strings"
)

type chainJob struct {
	frame      int
	session    *chainSession
	row        *rowSession
	input      []string
	inputBytes int
	output     map[string]string
}

var chainJobs = map[string]*chainJob{}

func chainPublicProfile(s *chainSession, p xsum.ChainRelease) map[string]interface{} {
	q, t, scale, radius := []string{}, []string{}, []string{}, []string{}
	parameters := []map[string]interface{}{}
	for lane, par := range s.profile.Params {
		q = append(q, par.RingQ().ModulusAtLevel[p.Level].String())
		t = append(t, strconv.FormatUint(par.PlaintextModulus(), 10))
		scale = append(scale, strconv.FormatUint(p.Scale[lane], 10))
		radius = append(radius, p.Radius[lane].String())
		parameters = append(parameters, xsum.StandardRecord(par))
	}
	return map[string]interface{}{"q": q, "t": t, "scale": scale, "noise_radius": radius, "parameters": parameters, "n": s.profile.Params[0].N(), "slot_multiplier": s.profile.Params[0].N(), "outputs": p.Outputs, "bound": s.bound.String(), "fraction": float64(chainFactors(s)*s.spec.Fraction) / 2, "level": p.Level, "names": p.Names}
}
func handleChain() {
	if !commandSessionActive {
		mpcFatalError("Chain work requires a private worker session")
	}
	var in struct {
		Action, Session, Job, Peer, Message, Value string
		Number, Block                              int
		Spec                                       chainSpec
		Admission                                  crossAdmission
		Values                                     []byte
		Weights                                    [][]byte
		Valid                                      bool
		Residues                                   [][]uint64
		OtherJobs                                  []string
	}
	mpcReadInput(&in)
	j := chainJobs[in.Job]
	if in.Action == "begin" {
		if j != nil {
			mpcFatalError("Use a fresh chain job")
		}
		s, err := newChainSession(federations[in.Session], in.Spec, in.Admission)
		if err != nil {
			mpcFatalError(err.Error())
		}
		j = &chainJob{session: s, frame: 786432}
		if s.spec.Row != nil || in.Block != 0 {
			if in.Block != 131072 && in.Block != 8388608 {
				mpcFatalError("Invalid chain frame size")
			}
			j.frame = in.Block
		}
		chainJobs[in.Job] = j
		if s.spec.Row != nil {
			j.row = newRowSession(s)
		}
	} else if j == nil {
		mpcFatalError("The chain worker was lost; restart the fit")
	}
	if j.frame == 0 {
		j.frame = 786432
	}
	s := j.session
	out := map[string]interface{}{"ok": true}
	messages := map[string]string{}
	var err error
	message := in.Message
	if in.Action != "put" && in.Action != "get" {
		message = strings.Join(j.input, "") + message
		j.input = nil
		j.inputBytes = 0
	}
	if j.row != nil {
		for _, action := range []string{"upload", "receive", "release", "share", "checked", "ack", "next-block", "accumulate"} {
			if in.Action == action {
				mpcFatalError("Use the committed protected-row graph")
			}
		}
	}
	quantize := func(v []byte) []*big.Int {
		z, err := crossIntegers(v, s.spec.Fraction)
		if err != nil {
			mpcFatalError(err.Error())
		}
		return z
	}
	if strings.HasPrefix(in.Action, "row-") && j.row == nil {
		mpcFatalError("Missing protected-row graph")
	}
	switch in.Action {
	case "begin":
		messages, err = s.agreements()
		if s.spec.Row != nil && s.spec.Row.AdaptiveOutputs {
			out["row_outputs"] = s.spec.Row.Outputs
		}
		out["n"] = s.profile.Params[0].N()
		out["blocks"] = s.blocks()
		out["key_lanes"] = 1
		if s.spec.Row != nil && s.spec.Row.Packed {
			out["key_lanes"] = len(s.profile.Params)
		}
	case "confirm":
		err = s.confirm(in.Peer, message)
	case "keys":
		messages, err = s.keyMessages()
	case "accept-keys":
		err = s.acceptKeys(in.Peer, message)
	case "upload":
		var m string
		m, err = s.sendRow(quantize(in.Values))
		if err == nil {
			messages[s.spec.Route[s.stage]] = m
		}
	case "receive":
		err = s.receiveRow(message)
	case "release":
		var parts xsum.Parts
		var plan xsum.ChainRelease
		messages, parts, plan, err = s.release()
		if err == nil {
			out["parts"] = crossPublicParts(parts)
			out["profile"] = chainPublicProfile(s, plan)
		}
	case "share":
		var parts xsum.Parts
		var alpha []uint64
		parts, alpha, err = s.share(message)
		if err == nil {
			out["parts"] = crossPublicParts(parts)
			out["alpha"] = crossPublicMultipliers(alpha)
		}
	case "checked":
		messages, err = s.checked(in.Valid)
	case "ack":
		err = s.acknowledge(in.Peer, message)
	case "next-block":
		err = s.nextBlock()
	case "accumulate":
		weights := make([][]*big.Int, len(in.Weights))
		for i, w := range in.Weights {
			weights[i] = quantize(w)
		}
		err = s.accumulate(weights)
	case "row-upload":
		var m string
		m, err = j.row.upload(quantize(in.Values))
		if err == nil {
			messages[s.spec.Route[1]] = m
		}
	case "row-input":
		err = j.row.receiveInput(message)
	case "row-combine", "row-evaluate":
		weights := make([][]*big.Int, len(in.Weights))
		for i, w := range in.Weights {
			weights[i] = quantize(w)
		}
		if in.Action == "row-combine" {
			err = j.row.combine(weights)
		} else {
			err = j.row.evaluate(in.Number, weights)
		}
	case "row-forward":
		var m string
		m, err = j.row.forward()
		if err == nil {
			messages[j.row.forwardTarget()] = m
		}
	case "row-branch":
		err = j.row.receiveBranch(message)
	case "row-combine2":
		weights := make([][]*big.Int, len(in.Weights))
		for i, w := range in.Weights {
			weights[i] = quantize(w)
		}
		err = j.row.combine2(weights)
	case "row-forward2":
		var m string
		m, err = j.row.forwardCombo(in.Peer)
		if err == nil {
			messages[in.Peer] = m
		}
	case "row-receive2":
		err = j.row.receiveCombo(message)
	case "row-receive":
		err = j.row.receiveRow(message)
	case "row-next":
		err = j.row.next()
	case "row-release":
		var parts xsum.Parts
		var plan xsum.ChainRelease
		messages, parts, plan, err = j.row.release()
		if err == nil {
			out["parts"] = crossPublicParts(parts)
			out["profile"] = chainPublicProfile(s, plan)
		}
	case "row-share":
		var parts xsum.Parts
		var alpha []uint64
		parts, alpha, err = j.row.share(message)
		if err == nil {
			out["parts"] = crossPublicParts(parts)
			out["alpha"] = crossPublicMultipliers(alpha)
		}
	case "row-checked":
		messages, err = j.row.verify(in.Valid)
	case "row-ack":
		err = j.row.ack(in.Peer, message)
	case "admission-values":
		messages, err = s.admissionValues(in.Residues)
	case "admission-masks":
		messages, err = s.admissionMasks(in.Peer, message)
	case "admission-verify", "admission-counts":
		if in.Action == "admission-verify" {
			messages, err = s.admissionVerify(message)
		} else {
			err = s.admissionCounts(in.Peer, message)
		}
		if err == nil && s.phase == "admission-complete" {
			// Private worker-to-R result: the endpoint keeps the counts on the server.
			out["counts"] = s.adm.counts
		}
	case "admission-decide":
		others := []*chainSession{}
		for _, name := range in.OtherJobs {
			other := chainJobs[name]
			if other == nil || other == j {
				err = errors.New("Complete every admission chain before applying disclosure rules")
				break
			}
			others = append(others, other.session)
		}
		if err == nil {
			messages, err = s.admissionDecide(others, in.Admission)
		}
	case "admission-confirm":
		err = s.admissionConfirm(in.Peer, message)
		if err == nil {
			out["done"] = s.adm.done
			if s.adm.done {
				out["rule"] = s.adm.rule
				out["admitted"] = s.adm.admitted
			}
		}

	case "put":
		if in.Number != len(j.input)+1 || len(in.Value) > 983040 || j.inputBytes+len(in.Value) > 128<<20 {
			err = errors.New("Invalid or oversized chain transfer")
		} else {
			j.input = append(j.input, in.Value)
			j.inputBytes += len(in.Value)
		}
	case "get":
		value := j.output[in.Peer]
		start := (in.Number - 1) * j.frame
		if start < 0 || start >= len(value) {
			err = errors.New("Invalid chain output block")
		} else {
			out["value"] = value[start:min(start+j.frame, len(value))]
			if start+j.frame >= len(value) {
				delete(j.output, in.Peer)
			}
		}
	case "close":
		if j.row != nil {
			j.row.close()
		}
		s.close()
		delete(chainJobs, in.Job)
	default:
		err = errors.New("Unknown chain operation")
	}
	if err == nil && j.row != nil {
		wire := map[string]int{}
		switch in.Action {
		case "keys":
			if s.spec.Row.Packed {
				wire["public_key_bytes"] = s.sentPublicBytes
				wire["galois_key_bytes"] = s.sentPackingBytes
			} else {
				for _, peer := range s.members {
					if peer != s.f.self.Body.Key && !s.peerHasKeys[peer] {
						wire["public_key_bytes"] += 2 * keyBytes(s.epoch.public)
					}
				}
			}
		case "row-upload", "row-forward":
			level, parts := s.profile.Params[0].MaxLevel(), 1
			if in.Action == "row-forward" {
				level--
				parts = 2
			}
			raw, e := xsum.ChainBytes(s.profile, level, parts, true)
			if e != nil {
				err = e
			} else {
				wire["main_upload_bytes"] = raw
				wire["check_upload_bytes"] = raw
			}
		case "row-release":
			plan, e := j.row.plan()
			if e != nil {
				err = e
			} else {
				raw, e := xsum.ChainBytes(s.profile, plan.Level, 1, true)
				if e != nil {
					err = e
				} else {
					remote := 0
					for _, name := range plan.Names {
						if name != s.f.self.Body.Key {
							remote++
						}
					}
					wire["total_reply_bytes"] = 2 * raw * plan.Outputs * remote
					wire["probe_reply_bytes"] = 2 * raw * remote
					if len(plan.PackedNames) > 0 {
						wire["total_reply_bytes"] = 2 * raw * remote
						wire["probe_reply_bytes"] = 0
					}
				}
			}
		}
		if len(wire) > 0 {
			out["wire"] = wire
		}
	}

	if err != nil {
		mpcFatalError(err.Error())
	}
	if s.phase == "closed" {
		j.input, j.output = nil, nil
		j.inputBytes = 0
	}
	if len(messages) > 0 {
		framed := map[string]interface{}{}
		j.output = map[string]string{}
		for peer, m := range messages {
			if len(m) <= j.frame {
				framed[peer] = map[string]interface{}{"message": m}
			} else {
				j.output[peer] = m
				framed[peer] = map[string]interface{}{"blocks": (len(m)-1)/j.frame + 1}
			}
		}
		out["messages"] = framed
	}
	// Only the state needed for the next protocol action remains live here.
	// In a longer chain, idle owners otherwise retain the temporary heap from
	// key decoding and releases until the entire output tile has finished.
	switch in.Action {
	case "keys", "accept-keys", "receive", "release", "share", "ack", "next-block", "upload", "accumulate":
		compactCrossHeap()
	case "get":
		// A large release can span many chunks before its acknowledgements.
		// Reclaim intermediate encodings while the retained frame is drained.
		if j.row != nil || in.Number%8 == 0 {
			compactCrossHeap()
		}
	}
	mpcWriteOutput(out)
}

// Quantized factors in a released total: one per route owner, and the third
// owner's second combination on a three-owner protected-row graph.
func chainFactors(s *chainSession) int {
	if s.spec.Row != nil && s.spec.Row.three() {
		return len(s.spec.Route) + 1
	}
	return len(s.spec.Route)
}
