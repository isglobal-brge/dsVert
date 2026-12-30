package main

import (
	"crypto/rand"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/mpc"
)

const mpcTestPrime = "115792089237316195423570985008687907853269984665640564039457584007913129639747"

// Test dealer: absent from production sources, dispatch, registrations and R.
// Its desk is setup-only; the relay receives authenticated envelopes only.
type mpcDealer struct {
	mu     sync.Mutex
	owners []string
	p      *big.Int
	alpha  map[string]*big.Int
	items  map[string]map[string][]mpc.LocalMaterial
	masks  map[string]*big.Int
	bad    bool
}
type mpcDealerOwner struct {
	desk  *mpcDealer
	owner string
	used  map[string]bool
}

func (d *mpcDealerOwner) Init(p mpc.Plan, owner string, a *big.Int) error {
	d.desk.mu.Lock()
	defer d.desk.mu.Unlock()
	d.owner = owner
	d.used = map[string]bool{}
	d.desk.alpha[owner] = new(big.Int).Set(a)
	return nil
}
func (d *mpcDealer) mod(x *big.Int) *big.Int { return new(big.Int).Mod(x, d.p) }
func (d *mpcDealer) random() *big.Int {
	v, err := rand.Int(rand.Reader, d.p)
	if err != nil {
		panic(err)
	}
	return v
}
func (d *mpcDealer) share(x *big.Int) map[string]mpc.LocalMaterial {
	a := new(big.Int)
	for _, v := range d.alpha {
		a.Add(a, v)
	}
	rest, mac := d.mod(x), d.mod(new(big.Int).Mul(a, x))
	out := map[string]mpc.LocalMaterial{}
	for i, owner := range d.owners {
		v, m := rest, mac
		if i < len(d.owners)-1 {
			v = d.random()
			m = d.random()
		}
		out[owner] = mpc.LocalMaterial{X: new(big.Int).Set(v), MAC: new(big.Int).Set(m)}
		rest = d.mod(new(big.Int).Sub(rest, v))
		mac = d.mod(new(big.Int).Sub(mac, m))
	}
	return out
}
func (d *mpcDealerOwner) Mask(id, owner string) (mpc.LocalMaterial, *big.Int, error) {
	desk := d.desk
	desk.mu.Lock()
	defer desk.mu.Unlock()
	if d.used[id] {
		return mpc.LocalMaterial{}, nil, errors.New("consumed test mask")
	}
	d.used[id] = true
	if desk.items[id] == nil {
		r := desk.random()
		desk.masks[id] = r
		parts := desk.share(r)
		desk.items[id] = map[string][]mpc.LocalMaterial{}
		for peer, v := range parts {
			desk.items[id][peer] = []mpc.LocalMaterial{v}
		}
	}
	var clear *big.Int
	if d.owner == owner {
		clear = new(big.Int).Set(desk.masks[id])
	}
	v := desk.items[id][d.owner][0]
	delete(desk.items[id], d.owner)
	return v, clear, nil
}
func (d *mpcDealerOwner) Triple(id string) ([3]mpc.LocalMaterial, error) {
	desk := d.desk
	desk.mu.Lock()
	defer desk.mu.Unlock()
	if d.used[id] {
		return [3]mpc.LocalMaterial{}, errors.New("consumed test triple")
	}
	d.used[id] = true
	if desk.items[id] == nil {
		a, b := desk.random(), desk.random()
		c := desk.mod(new(big.Int).Mul(a, b))
		parts := []map[string]mpc.LocalMaterial{desk.share(a), desk.share(b), desk.share(c)}
		// Deliberately invalid fixture material exercises the incident transition.
		// It is not a network mutation or an attack driver.
		if desk.bad {
			v := parts[0][desk.owners[0]]
			v.MAC.Add(v.MAC, big.NewInt(1))
			v.MAC.Mod(v.MAC, desk.p)
		}
		desk.items[id] = map[string][]mpc.LocalMaterial{}
		for _, peer := range desk.owners {
			for _, part := range parts {
				desk.items[id][peer] = append(desk.items[id][peer], part[peer])
			}
		}
	}
	values := desk.items[id][d.owner]
	delete(desk.items[id], d.owner)
	return [3]mpc.LocalMaterial{values[0], values[1], values[2]}, nil
}
func (*mpcDealerOwner) Close() {}

type mpcRound struct {
	owner int
	step  string
	out   map[string]string
	reply chan map[string]string
}
type mpcRun struct {
	shares [][]byte
	err    error
}

func mpcFixture(t *testing.T, k int, bad bool) ([]*federation, mpc.Plan, *mpcDealer) {
	t.Helper()
	fs, hs, alignment, trust := federationFixture(t, k)
	for _, f := range fs {
		if err := f.bind(hs, alignment, trust); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range fs {
		for _, g := range fs {
			if f == g {
				continue
			}
			message, err := f.seal(g.self.Body.Key, "confirm", []byte("ready"))
			if err != nil {
				t.Fatal(err)
			}
			data, err := g.open(f.self.Body.Key, "confirm", message)
			if err != nil || string(data) != "ready" {
				t.Fatal("federation confirmation", err)
			}
		}
	}
	for _, f := range fs {
		f.ready = true
	}
	p := mpc.Plan{Version: "draft2-test", Job: "synthetic", Family: "product", Alignment: "synthetic", Cohort: "complete", Prime: mpcTestPrime, MaskBits: 64, CheckBits: 40, OTBits: 128, MemoryBytes: 1 << 20}
	for _, f := range fs {
		p.Owners = append(p.Owners, f.self.Body.Key)
		p.Sources = append(p.Sources, mpc.Source{Owner: f.self.Body.Key, Revision: "synthetic-1"})
	}
	p.Wires = []mpc.Wire{{Name: "x", Op: "input", Owner: p.Owners[0], Bound: "16"}, {Name: "y", Op: "input", Owner: p.Owners[k-1], Bound: "16"}, {Name: "product", Op: "mul", Inputs: []string{"x", "y"}, Bound: "256"}}
	p.Releases = []string{"product"}
	p.Exits = []string{"product"}
	prime, _ := new(big.Int).SetString(mpcTestPrime, 10)
	return fs, p, &mpcDealer{owners: p.Owners, p: prime, alpha: map[string]*big.Int{}, items: map[string]map[string][]mpc.LocalMaterial{}, masks: map[string]*big.Int{}, bad: bad}
}
func TestMPCOnlineFederation(t *testing.T) {
	testMPCOnlineFederation(t, false)
}
func TestMPCMASCOTFederation(t *testing.T) {
	testMPCOnlineFederation(t, true)
}
func testMPCOnlineFederation(t *testing.T, mascot bool) {
	for _, k := range []int{2, 3} {
		for _, bad := range []bool{false, true} {
			if mascot && bad {
				continue
			}
			for _, exit := range []bool{false, true} {
				fs, p, desk := mpcFixture(t, k, bad)
				if mascot {
					p.MemoryBytes = 64 << 20
				}
				rounds := make(chan mpcRound, k)
				done := make(chan mpcRun, k)
				cancel := make(chan struct{})
				var once sync.Once
				sessions := make([]*mpc.Session, k)
				for i, f := range fs {
					index := i
					relay := func(step string, out map[string]string) (map[string]string, error) {
						reply := make(chan map[string]string, 1)
						select {
						case rounds <- mpcRound{index, step, out, reply}:
						case <-cancel:
							return nil, errors.New("batch ended")
						}
						select {
						case data := <-reply:
							return data, nil
						case <-cancel:
							return nil, errors.New("batch ended")
						}
					}
					var err error
					var backend mpc.Backend
					if !mascot {
						backend = &mpcDealerOwner{desk: desk}
					}
					sessions[i], err = newMPCSession(f, p, backend, relay)
					if err != nil {
						t.Fatal(err)
					}
				}
				for i, s := range sessions {
					go func(i int, s *mpc.Session) {
						run := func() ([][]byte, error) {
							if _, err := s.Release([]string{"product"}); err == nil {
								return nil, errors.New("early release")
							}
							if err := s.Begin("batch-1"); err != nil {
								return nil, err
							}
							var x, y []*big.Int
							if i == 0 {
								x = []*big.Int{big.NewInt(-13)}
							}
							if i == k-1 {
								y = []*big.Int{big.NewInt(7)}
							}
							a, err := s.Input(p.Owners[0], "x", x)
							if err != nil {
								return nil, err
							}
							b, err := s.Input(p.Owners[k-1], "y", y)
							if err != nil {
								return nil, err
							}
							if _, err = s.Mul("product", a[0], b[0]); err != nil {
								return nil, err
							}
							if _, err = s.Release([]string{"product"}); err == nil {
								return nil, errors.New("unchecked release")
							}
							if err = s.Check("batch-1"); err != nil {
								return nil, err
							}
							if _, err = s.Release([]string{"x"}); err == nil {
								return nil, errors.New("unplanned release")
							}
							if exit {
								return s.Exit([]string{"product"})
							}
							return s.Release([]string{"product"})
						}
						result, err := run()
						if err != nil {
							once.Do(func() { close(cancel) })
							s.Abort()
						}
						done <- mpcRun{result, err}
					}(i, s)
				}
				completed, failed := 0, 0
				parts := [][]byte{}
				phases := []string{}
				pending := []mpcRound{}
				timer := time.NewTimer(60 * time.Second)
				for completed < k {
					select {
					case r := <-rounds:
						pending = append(pending, r)
						if len(pending) == k {
							step := pending[0].step
							phases = append(phases, step)
							for _, r := range pending {
								if r.step != step {
									t.Fatal("owner phase differs")
								}
							}
							for _, r := range pending {
								in := map[string]string{}
								for _, sender := range pending {
									if sender.owner != r.owner {
										in[p.Owners[sender.owner]] = sender.out[p.Owners[r.owner]]
									}
								}
								r.reply <- in
							}
							pending = nil
						}
					case r := <-done:
						completed++
						if r.err != nil {
							failed++
						} else {
							parts = append(parts, r.shares[0])
						}
					case <-timer.C:
						t.Fatal("MPC fixture stalled")
					}
				}
				timer.Stop()
				if bad {
					if failed != k || len(parts) != 0 {
						t.Fatal("failed check released")
					}
				} else {
					if failed != 0 {
						t.Fatal("valid batch failed")
					}
					f, _ := mpc.NewField(mpcTestPrime)
					got, _, err := f.Reconstruct(parts, 0)
					if err != nil || got != -91 {
						t.Fatal("product", got, err)
					}
					if mascot {
						var online []string
						for _, phase := range phases {
							if !strings.Contains(phase, "/prep/") {
								online = append(online, phase)
							}
						}
						phases = online
					}
					want := []string{"input/x", "input/y", "mul/product", "echo", "seed-commit", "seed-open", "residual-commit", "residual-open", "checked"}
					if len(phases) != len(want) {
						t.Fatal("wrong phase count", len(phases))
					}
					for i, name := range want {
						if !strings.HasSuffix(phases[i], "/"+name) {
							t.Fatal("wrong phase order")
						}
					}
				}
				for i, s := range sessions {
					if _, err := s.Release([]string{"product"}); err == nil {
						t.Fatal("reused check")
					}
					s.Close()
					for _, peer := range p.Owners {
						if peer == p.Owners[i] {
							continue
						}
						_, err := os.Stat(incidentPath(fs[i], peer))
						if bad && err != nil {
							t.Fatal("missing owner incident", err)
						}
						files, _ := filepath.Glob(incidentPath(fs[i], peer) + ".*.pending")
						if !bad && len(files) > 0 {
							t.Fatal("completed check left pending")
						}
					}
					_, err := newMPCSession(fs[i], p, &mpcDealerOwner{desk: desk}, func(string, map[string]string) (map[string]string, error) { return nil, nil })
					if bad && err == nil {
						t.Fatal("incident restart allowed")
					}
				}
			}
		}
	}
}
