package main

import (
	"errors"
	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"math/big"
	"strconv"
	"strings"
)

type chainJob struct {
	session    *chainSession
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
	return map[string]interface{}{"q": q, "t": t, "scale": scale, "noise_radius": radius, "parameters": parameters, "n": s.profile.Params[0].N(), "slot_multiplier": s.profile.Params[0].N(), "outputs": p.Outputs, "bound": s.bound.String(), "fraction": float64(len(s.spec.Route)*s.spec.Fraction) / 2, "level": p.Level, "names": p.Names}
}
func handleChain() {
	if !commandSessionActive {
		mpcFatalError("Chain work requires a private worker session")
	}
	var in struct {
		Action, Session, Job, Peer, Message, Value string
		Number                                     int
		Spec                                       chainSpec
		Admission                                  crossAdmission
		Values                                     []byte
		Weights                                    [][]byte
		Valid                                      bool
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
		j = &chainJob{session: s}
		chainJobs[in.Job] = j
	} else if j == nil {
		mpcFatalError("The chain worker was lost; restart the fit")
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
	quantize := func(v []byte) []*big.Int {
		z, err := crossIntegers(v, s.spec.Fraction)
		if err != nil {
			mpcFatalError(err.Error())
		}
		return z
	}
	switch in.Action {
	case "begin":
		messages, err = s.agreements()
		out["n"] = s.profile.Params[0].N()
		out["blocks"] = s.blocks()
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
			out["alpha"] = alpha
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
	case "put":
		if in.Number != len(j.input)+1 || len(in.Value) > 786432 || j.inputBytes+len(in.Value) > 128<<20 {
			err = errors.New("Invalid or oversized chain transfer")
		} else {
			j.input = append(j.input, in.Value)
			j.inputBytes += len(in.Value)
		}
	case "get":
		value := j.output[in.Peer]
		start := (in.Number - 1) * 786432
		if start < 0 || start >= len(value) {
			err = errors.New("Invalid chain output block")
		} else {
			out["value"] = value[start:min(start+786432, len(value))]
		}
	case "close":
		s.close()
		delete(chainJobs, in.Job)
	default:
		err = errors.New("Unknown chain operation")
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
			if len(m) <= 786432 {
				framed[peer] = map[string]interface{}{"message": m}
			} else {
				j.output[peer] = m
				framed[peer] = map[string]interface{}{"blocks": (len(m)-1)/786432 + 1}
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
		if in.Number%8 == 0 {
			compactCrossHeap()
		}
	}
	mpcWriteOutput(out)
}
