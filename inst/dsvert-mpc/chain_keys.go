package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
)

// Epochs belong only to a live federation. Their serialized public keys and
// dense private keys have a bounded cache; active jobs pin their epoch. A cache
// miss is an explicit new generation, never a reuse of a stale peer key.
const chainKeyCacheBytes = 128 << 20

type chainPeerKey struct {
	Generation string
	Keys       xsum.Keys
}
type chainEpoch struct {
	uncached    bool
	context     [32]byte
	generation  string
	owner       *xsum.Owner
	public      xsum.Keys
	peers       map[string]chainPeerKey
	refs, bytes int
	stamp       uint64
}
type chainAgreement struct {
	Digest     [32]byte
	Generation string
	Domain     string
	Known      map[string]string
}
type chainKeyMessage struct {
	Generation string
	Keys       xsum.Keys
}

type rowKeyLaneMessage struct {
	Generation string
	Lane       int
	Keys       xsum.Keys
}

func keyBytes(keys xsum.Keys) int {
	n := 0
	for _, lane := range keys {
		n += len(lane.Public)
		for _, group := range lane.Packing {
			for _, poly := range group {
				n += len(poly)
			}
		}
	}
	return n
}

func (f *federation) trimChainKeys() {
	for {
		total, idle := 0, 0
		var oldest *chainEpoch
		var id [32]byte
		for key, epoch := range f.chainKeys {
			total += epoch.bytes
			if epoch.refs == 0 {
				idle++
			}
			if epoch.refs == 0 && (oldest == nil || epoch.stamp < oldest.stamp) {
				oldest, id = epoch, key
			}
		}
		if total <= chainKeyCacheBytes && idle <= 1 || oldest == nil {
			return
		}
		oldest.owner.Close()
		delete(f.chainKeys, id)
	}
}

func (f *federation) acquireChainKeys(profile xsum.Profile, packing ...bool) (*chainEpoch, error) {
	parameters := []map[string]interface{}{}
	for _, par := range profile.Params {
		parameters = append(parameters, xsum.StandardRecord(par))
	}
	id := sha256.Sum256(append(append([]byte("dsVert chain key epoch v1\x00"), f.context...), canonical(struct {
		Parameters []map[string]interface{}
		Packing    bool
	}{parameters, profile.Chain.Packing > 0})...))
	if f.chainKeys == nil {
		f.chainKeys = map[[32]byte]*chainEpoch{}
	}
	epoch := f.chainKeys[id]
	if epoch == nil {
		// Parameter tables and encryption workspaces are additional to the
		// serialized-key byte budget. Retain one compatible idle epoch, never
		// a collection of inactive profiles while allocating a different one.
		for key, old := range f.chainKeys {
			if old.refs == 0 {
				old.owner.Close()
				delete(f.chainKeys, key)
			}
		}
		compactCrossHeap()
		var fresh [32]byte
		if _, err := rand.Read(fresh[:]); err != nil {
			return nil, err
		}
		owner, err := xsum.NewOwner(profile, id, f.self.Body.Key)
		if err != nil {
			return nil, err
		}
		wantPacking := profile.Chain.Packing > 0
		if len(packing) > 0 {
			wantPacking = packing[0]
		}
		public, err := owner.Keys(wantPacking)
		if err != nil {
			owner.Close()
			return nil, err
		}
		privateBytes := 0
		for _, par := range profile.Params {
			privateBytes += 8*par.N()*(par.QCount()+par.PCount()) + 8
		}
		epoch = &chainEpoch{context: id, generation: hex.EncodeToString(fresh[:]), owner: owner,
			public: public, peers: map[string]chainPeerKey{}, bytes: keyBytes(public) + privateBytes}
		if profile.Chain.Packing > 0 {
			epoch.uncached = true
		} else {
			f.chainKeys[id] = epoch
		}
	}
	epoch.refs++
	f.chainClock++
	epoch.stamp = f.chainClock
	f.trimChainKeys()
	return epoch, nil
}

func (s *chainSession) evaluatorFromEpoch(peer string, keys xsum.Keys) error {
	if peer == s.f.self.Body.Key && s.profile.Chain.Packing > 0 {
		public := make(xsum.Keys, len(keys))
		for i, k := range keys {
			public[i].Public = k.Public
		}
		keys = public
	}
	e, err := xsum.NewChainEvaluator(s.profile, s.epoch.context, peer, keys)
	if err != nil {
		return err
	}
	s.keys[peer], err = e.ForJob(s.profile, s.digest)
	return err
}

func (s *chainSession) acceptEpochKey(peer string, message chainKeyMessage) error {
	if message.Generation != s.generations[peer] {
		return errors.New("Chain key generation differs from its agreement")
	}
	keys := message.Keys
	if len(keys) == 0 {
		cached := s.epoch.peers[peer]
		if cached.Generation != message.Generation {
			return errors.New("Missing chain key generation; restart this fit")
		}
		keys = cached.Keys
	}
	if err := s.evaluatorFromEpoch(peer, keys); err != nil {
		return err
	}
	s.epoch.bytes -= keyBytes(s.epoch.peers[peer].Keys)
	s.epoch.peers[peer] = chainPeerKey{Generation: message.Generation, Keys: keys}
	s.epoch.bytes += keyBytes(keys)
	return nil
}

func (f *federation) closeChainKeys() {
	epochs := f.chainKeys
	f.chainKeys = nil
	f.ready = false
	for id, job := range chainJobs {
		if job.session.f == f {
			if job.row != nil {
				job.row.close()
			}
			job.session.close()
			delete(chainJobs, id)
		}
	}
	for _, epoch := range epochs {
		epoch.owner.Close()
	}
}

func (s *chainSession) rowKeyMessages() (map[string]string, error) {
	if s.phase != "keys" || s.sentKeyLanes >= len(s.profile.Params) {
		return nil, errors.New("Unexpected packed-row keys")
	}
	if s.own == nil {
		var err error
		s.own, err = s.epoch.owner.ForJob(s.profile, s.digest)
		if err != nil {
			return nil, err
		}
		if err = s.evaluatorFromEpoch(s.f.self.Body.Key, s.epoch.public); err != nil {
			return nil, err
		}
	}
	lane := s.sentKeyLanes
	out := map[string]string{}
	s.sentPublicBytes = 2 * (len(s.members) - 1) * len(s.epoch.public[lane].Public)
	s.sentPackingBytes = 0
	for _, group := range s.epoch.public[lane].Packing {
		for _, poly := range group {
			s.sentPackingBytes += 2 * (len(s.members) - 1) * len(poly)
		}
	}
	for _, peer := range s.members {
		if peer == s.f.self.Body.Key {
			continue
		}
		m := rowKeyLaneMessage{Generation: s.epoch.generation, Lane: lane, Keys: xsum.Keys{s.epoch.public[lane]}}
		var err error
		out[peer], err = s.seal(peer, fmt.Sprintf("keys/%d", lane), m)
		if err != nil {
			return nil, err
		}
	}
	s.sentKeyLanes++
	s.ready()
	return out, nil
}
func (s *chainSession) acceptRowKeys(peer, message string) error {
	if s.phase != "keys" || peer == s.f.self.Body.Key || !s.contains(peer) || s.keyReceived[peer] {
		return errors.New("Unexpected packed-row key lane")
	}
	if s.partialKeys == nil {
		s.partialKeys = map[string]xsum.Keys{}
		s.partialCount = map[string]int{}
	}
	lane := s.partialCount[peer]
	var m rowKeyLaneMessage
	if err := s.open(peer, fmt.Sprintf("keys/%d", lane), message, &m); err != nil {
		return err
	}
	if m.Generation != s.generations[peer] || m.Lane != lane || len(m.Keys) != 1 {
		return errors.New("Packed-row key lane differs from its plan")
	}
	s.partialKeys[peer] = append(s.partialKeys[peer], m.Keys[0])
	s.partialCount[peer]++
	if s.partialCount[peer] == len(s.profile.Params) {
		if err := s.acceptEpochKey(peer, chainKeyMessage{Generation: m.Generation, Keys: s.partialKeys[peer]}); err != nil {
			return err
		}
		delete(s.partialKeys, peer)
		s.keyReceived[peer] = true
	}
	s.ready()
	return nil
}
