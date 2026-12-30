package main

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/mpc"
)

// The engine is not in the worker dispatch or DataSHIELD registry. The dealer
// implementation and its worker live only in _test.go. Entry remains unavailable.
// This adapter reuses federation channels and the core incident files.
type mpcRelay func(step string, out map[string]string) (map[string]string, error)
type mpcTransport struct {
	f      *federation
	owners []string
	relay  mpcRelay
}

func (t *mpcTransport) Exchange(step string, own []byte) (map[string][]byte, error) {
	payloads := map[string][]byte{}
	for _, peer := range t.owners {
		payloads[peer] = own
	}
	return t.ExchangePeers(step, payloads)
}
func (t *mpcTransport) ExchangePeers(step string, own map[string][]byte) (map[string][]byte, error) {
	out := map[string]string{}
	for _, peer := range t.owners {
		if peer == t.f.self.Body.Key {
			continue
		}
		if err := (&crossSession{f: t.f, peer: peer}).checkIncident(); err != nil {
			return nil, err
		}
		message, err := t.f.seal(peer, step, own[peer])
		if err != nil {
			return nil, err
		}
		out[peer] = message
	}
	incoming, err := t.relay(step, out)
	if err != nil {
		return nil, err
	}
	if len(incoming) != len(out) {
		return nil, errors.New("MPC relay round is incomplete")
	}
	result := map[string][]byte{t.f.self.Body.Key: append([]byte{}, own[t.f.self.Body.Key]...)}
	for _, peer := range t.owners {
		if peer == t.f.self.Body.Key {
			continue
		}
		data, err := t.f.open(peer, step, incoming[peer])
		if err != nil {
			return nil, err
		}
		result[peer] = data
	}
	return result, nil
}

type mpcJournal struct {
	f      *federation
	owners []string
	plan   [32]byte
}

func (j *mpcJournal) digest(batch string) [32]byte {
	return sha256.Sum256(append(append(append([]byte("dsVert MPC pending v1"), j.f.context...), j.plan[:]...), []byte(batch)...))
}
func (j *mpcJournal) Pending(batch string) error {
	var errs []error
	for _, peer := range j.owners {
		if peer != j.f.self.Body.Key {
			errs = append(errs, recordVerification(j.f, peer, j.digest(batch), "verification pending"))
		}
	}
	return errors.Join(errs...)
}
func (j *mpcJournal) Incident(reason string) error {
	var errs []error
	for _, peer := range j.owners {
		if peer != j.f.self.Body.Key {
			errs = append(errs, recordVerification(j.f, peer, j.plan, reason))
		}
	}
	return errors.Join(errs...)
}
func (j *mpcJournal) Complete(batch string) error {
	for _, peer := range j.owners {
		if peer == j.f.self.Body.Key {
			continue
		}
		if err := (&crossSession{f: j.f, peer: peer}).checkIncident(); err != nil {
			return err
		}
		if err := os.Remove(verificationPendingPath(j.f, peer, j.digest(batch))); err != nil {
			return err
		}
	}
	d, err := os.Open(j.f.root)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func newMPCSession(f *federation, plan mpc.Plan, backend mpc.Backend, relay mpcRelay) (*mpc.Session, error) {
	if f == nil || !f.ready || relay == nil || len(plan.Owners) != len(f.peers) {
		return nil, errors.New("MPC requires the confirmed complete federation")
	}
	digest, err := plan.Digest()
	if err != nil {
		return nil, err
	}
	for _, peer := range plan.Owners {
		if f.peers[peer].Body.Key == "" {
			return nil, errors.New("MPC owner outside federation")
		}
		if peer == f.self.Body.Key {
			continue
		}
		if err = (&crossSession{f: f, peer: peer}).checkIncident(); err != nil {
			return nil, err
		}
		paths, e := filepath.Glob(incidentPath(f, peer) + ".*.pending")
		if e != nil {
			return nil, e
		}
		if len(paths) > 0 {
			return nil, errCrossPending
		}
	}
	transport := &mpcTransport{f, plan.Owners, relay}
	journal := &mpcJournal{f, plan.Owners, digest}
	if backend == nil {
		backend = mpc.NewMASCOT(transport, journal)
	}
	return mpc.NewOnline(plan, f.self.Body.Key, transport, journal, backend)
}
