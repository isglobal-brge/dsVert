package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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

func (f *federation) acquireChainKeys(profile xsum.Profile) (*chainEpoch, error) {
	parameters := []map[string]interface{}{}
	for _, par := range profile.Params {
		parameters = append(parameters, xsum.StandardRecord(par))
	}
	id := sha256.Sum256(append(append([]byte("dsVert chain key epoch v1\x00"), f.context...), canonical(parameters)...))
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
		public, err := owner.Keys(false)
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
		f.chainKeys[id] = epoch
	}
	epoch.refs++
	f.chainClock++
	epoch.stamp = f.chainClock
	f.trimChainKeys()
	return epoch, nil
}

func (s *chainSession) evaluatorFromEpoch(peer string, keys xsum.Keys) error {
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
			job.session.close()
			delete(chainJobs, id)
		}
	}
	for _, epoch := range epochs {
		epoch.owner.Close()
	}
}
