package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/mpc"
)

// This entire fixture (dealer, worker and local control channel) is compiled
// only by go test -c. No production switch or registered method selects it.
type fixtureElement struct{ X, MAC string }
type fixtureMaterial struct {
	Values []fixtureElement
	Clear  string
}
type fixtureSetup struct {
	Owner, Alpha string
	Primitive    string
	Prime        string
	Owners       []string
	Count        int
}
type fixtureDealer struct {
	items         map[string]fixtureMaterial
	owner, socket string
	count         int
}

func (d *fixtureDealer) Init(p mpc.Plan, owner string, alpha *big.Int) error {
	connection, err := net.DialTimeout("unix", d.socket, 10*time.Second)
	if err != nil {
		return err
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(60 * time.Second))
	if err = json.NewEncoder(connection).Encode(fixtureSetup{Owner: owner, Alpha: alpha.String(), Primitive: os.Getenv("DSVERT_P5_PRIMITIVE"), Prime: p.Prime, Owners: p.Owners, Count: d.count}); err != nil {
		return err
	}
	d.owner = owner
	return json.NewDecoder(connection).Decode(&d.items)
}
func (d *fixtureDealer) take(id string) ([]mpc.LocalMaterial, *big.Int, error) {
	item, ok := d.items[id]
	if !ok {
		return nil, nil, errors.New("fixture material consumed")
	}
	delete(d.items, id)
	values := make([]mpc.LocalMaterial, len(item.Values))
	for i, v := range item.Values {
		a, ok := new(big.Int).SetString(v.X, 10)
		if !ok {
			return nil, nil, errors.New("invalid fixture residue")
		}
		b, ok := new(big.Int).SetString(v.MAC, 10)
		if !ok {
			return nil, nil, errors.New("invalid fixture MAC")
		}
		values[i] = mpc.LocalMaterial{X: a, MAC: b}
	}
	var clear *big.Int
	if item.Clear != "" {
		clear, _ = new(big.Int).SetString(item.Clear, 10)
	}
	return values, clear, nil
}
func (d *fixtureDealer) Mask(id, owner string) (mpc.LocalMaterial, *big.Int, error) {
	values, clear, err := d.take(id)
	if err != nil || len(values) != 1 {
		return mpc.LocalMaterial{}, nil, errors.New("invalid fixture mask")
	}
	if (owner == d.owner) != (clear != nil) {
		return mpc.LocalMaterial{}, nil, errors.New("fixture mask owner differs")
	}
	return values[0], clear, nil
}
func (d *fixtureDealer) Triple(id string) ([3]mpc.LocalMaterial, error) {
	values, _, err := d.take(id)
	if err != nil || len(values) != 3 {
		return [3]mpc.LocalMaterial{}, errors.New("invalid fixture triple")
	}
	return [3]mpc.LocalMaterial{values[0], values[1], values[2]}, nil
}
func (d *fixtureDealer) Close() { clear(d.items) }
func (d *fixtureDealer) RandomBits(id string, width uint) ([]mpc.LocalMaterial, error) {
	values, _, err := d.take(id)
	if err != nil || len(values) < int(width) {
		return nil, errors.New("invalid fixture bit batch")
	}
	for _, v := range values[width:] {
		v.X.SetInt64(0)
		v.MAC.SetInt64(0)
	}
	return values[:width], nil
}
func TestP5DealerProcess(t *testing.T) {
	if os.Getenv("DSVERT_P5_FIXTURE") != "dealer-process" {
		t.Skip("explicit synthetic test process only")
	}
	count, err := strconv.Atoi(os.Getenv("DSVERT_P5_OWNERS"))
	if err != nil || count < 2 || count > 3 {
		t.Fatal("fixture roster")
	}
	listener, err := net.Listen("unix", os.Getenv("DSVERT_P5_DEALER_SOCKET"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err = os.Chmod(os.Getenv("DSVERT_P5_DEALER_SOCKET"), 0600); err != nil {
		t.Fatal(err)
	}
	fmt.Println("P5_DEALER_READY")
	conns := make([]net.Conn, count)
	requests := make([]fixtureSetup, count)
	for i := range conns {
		conns[i], err = listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer conns[i].Close()
		conns[i].SetDeadline(time.Now().Add(60 * time.Second))
		if err = json.NewDecoder(conns[i]).Decode(&requests[i]); err != nil {
			t.Fatal(err)
		}
	}
	prime, _ := new(big.Int).SetString(requests[0].Prime, 10)
	desk := &mpcDealer{owners: requests[0].Owners, p: prime, alpha: map[string]*big.Int{}, items: map[string]map[string][]mpc.LocalMaterial{}, masks: map[string]*big.Int{}}
	local := map[string]map[string]fixtureMaterial{}
	for _, r := range requests {
		if r.Prime != requests[0].Prime || r.Count != requests[0].Count || len(r.Owners) != count {
			t.Fatal("fixture shape mismatch")
		}
		a, ok := new(big.Int).SetString(r.Alpha, 10)
		if !ok {
			t.Fatal("fixture key")
		}
		desk.alpha[r.Owner] = a
		local[r.Owner] = map[string]fixtureMaterial{}
	}
	for i := 0; i < 2; i++ {
		name := []string{"x", "y"}[i]
		owner := desk.owners[0]
		if i == 1 {
			owner = desk.owners[count-1]
		}
		r := desk.random()
		for peer, v := range desk.share(r) {
			item := fixtureMaterial{Values: []fixtureElement{{v.X.String(), v.MAC.String()}}}
			if peer == owner {
				item.Clear = r.String()
			}
			local[peer]["input/"+name] = item
		}
	}
	for h := 0; h < requests[0].Count; h++ {
		a, b := desk.random(), desk.random()
		parts := []map[string]mpc.LocalMaterial{desk.share(a), desk.share(b), desk.share(desk.mod(new(big.Int).Mul(a, b)))}
		for _, owner := range desk.owners {
			item := fixtureMaterial{}
			for _, p := range parts {
				v := p[owner]
				item.Values = append(item.Values, fixtureElement{v.X.String(), v.MAC.String()})
			}
			local[owner][fmt.Sprintf("mul/product%d", h)] = item
		}
	}
	for i, r := range requests {
		if i == 0 && r.Primitive != "" && r.Primitive != "product" {
			fixtureNumericMaterial(desk, local, r.Primitive, r.Count)
		}
		if err = json.NewEncoder(conns[i]).Encode(local[r.Owner]); err != nil {
			t.Fatal(err)
		}
	}
	// The separate fixture coordinator exits before the online relay runs.
	for _, a := range desk.alpha {
		a.SetInt64(0)
	}
	clear(local)
}

type fixtureCommand struct {
	Action   string
	Hellos   []hello
	Messages map[string]string
}
type fixtureReply struct {
	Phase, Step, Error      string
	Hello                   *hello
	Messages                map[string]string
	Shares                  [][]byte
	RawBytes, EnvelopeBytes uint64
	Rounds                  int
	BackendCosts            map[string]fixtureCost
	Prime                   string
	FieldBits               int
	BitBackend              string
	FieldProfile            string
	Fraction, WarmSteps     uint
	MemoryBytes             uint64 `json:",omitempty"`
}

func TestP5OwnerProcess(t *testing.T) {
	if os.Getenv("DSVERT_P5_FIXTURE") != "owner-process" {
		t.Skip("explicit synthetic test process only")
	}
	root := os.Getenv("DSVERT_P5_SERVICE_ROOT")
	batch, err := strconv.Atoi(os.Getenv("DSVERT_P5_BATCH"))
	if err != nil || batch < 1 {
		t.Fatal("fixture batch")
	}
	memoryMiB := uint64(256)
	if text := os.Getenv("DSVERT_P5_MEMORY_MIB"); text != "" {
		memoryMiB, err = strconv.ParseUint(text, 10, 64)
		if err != nil || (memoryMiB != 256 && memoryMiB != 512) {
			t.Fatal("fixture working-memory profile")
		}
	}
	f, err := newFederation(root, "p5-synthetic", "synthetic", "id", "non-permissive")
	if err != nil {
		t.Fatal(err)
	}
	encoder, decoder := json.NewEncoder(os.Stdout), json.NewDecoder(os.Stdin)
	if err = encoder.Encode(fixtureReply{Phase: "hello", Hello: &f.self}); err != nil {
		t.Fatal(err)
	}
	rounds := make(chan mpcRound, 1)
	done := make(chan mpcRun, 1)
	cancel := make(chan struct{})
	var once sync.Once
	var pending *mpcRound
	var terminal *fixtureReply
	var plan mpc.Plan
	fieldSized := false
	started := false
	backendCosts := map[string]fixtureCost{}
	raw, envelope, roundCount := uint64(0), uint64(0), 0
	relay := func(step string, out map[string]string) (map[string]string, error) {
		reply := make(chan map[string]string, 1)
		select {
		case rounds <- mpcRound{0, step, out, reply}:
		case <-cancel:
			return nil, errors.New("fixture cancelled")
		}
		select {
		case result := <-reply:
			return result, nil
		case <-cancel:
			return nil, errors.New("fixture cancelled")
		}
	}
	defer once.Do(func() { close(cancel) })
	for {
		var command fixtureCommand
		if err = decoder.Decode(&command); err != nil {
			return
		}
		response := fixtureReply{Phase: "waiting"}
		switch command.Action {
		case "bind":
			if started || len(plan.Owners) > 0 {
				t.Fatal("fixture already bound")
			}
			alignment := alignmentPlan{Purpose: "alignment", Open: "common-count"}
			trust := map[string]bool{}
			plan = mpc.Plan{Version: "draft2-synthetic-worker", Job: "synthetic-batch", Family: "product", Alignment: "synthetic", Cohort: "complete", Prime: mpcTestPrime, MaskBits: 64, CheckBits: 40, OTBits: 128, MemoryBytes: memoryMiB << 20}
			plan.Prime = fixturePrime()
			for _, h := range command.Hellos {
				alignment.Members = append(alignment.Members, member{h.Body.Key, "synthetic", "synthetic", "id"})
				key, _ := publicBytes(h.Body.Key)
				trust[string(key)] = true
				plan.Owners = append(plan.Owners, h.Body.Key)
				plan.Sources = append(plan.Sources, mpc.Source{Owner: h.Body.Key, Revision: "synthetic-1"})
			}
			if err = f.bind(command.Hellos, alignment, trust); err != nil {
				t.Fatal(err)
			}
			messages := map[string]string{}
			for _, peer := range plan.Owners {
				if peer != f.self.Body.Key {
					messages[peer], err = f.seal(peer, "confirm", []byte("ready"))
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			response = fixtureReply{Phase: "confirm", Messages: messages}
		case "start":
			if started || len(plan.Owners) < 2 {
				t.Fatal("invalid fixture start")
			}
			started = true
			for _, peer := range plan.Owners {
				if peer != f.self.Body.Key {
					value, e := f.open(peer, "confirm", command.Messages[peer])
					if e != nil || string(value) != "ready" {
						t.Fatal("fixture confirmation", e)
					}
				}
			}
			f.ready = true
			plan.Wires = []mpc.Wire{{Name: "x", Op: "input", Owner: plan.Owners[0], Bound: "16"}, {Name: "y", Op: "input", Owner: plan.Owners[len(plan.Owners)-1], Bound: "16"}}
			for h := 0; h < batch; h++ {
				name := fmt.Sprintf("product%d", h)
				plan.Wires = append(plan.Wires, mpc.Wire{Name: name, Op: "mul", Inputs: []string{"x", "y"}, Bound: "256"})
				plan.Releases = append(plan.Releases, name)
			}
			primitive := os.Getenv("DSVERT_P5_PRIMITIVE")
			if primitive != "" && primitive != "product" {
				fixtureNumericPlan(&plan, primitive, batch)
			}
			if os.Getenv("DSVERT_P5_FIELD") == "sized" || os.Getenv("DSVERT_P5_FIELD") == "" && len(plan.Owners) == 2 && batch >= 1024 && (primitive == "truncpr" || primitive == "compare") {
				fieldSized = true
				plan, err = plan.WithSizedField()
				if err != nil {
					t.Fatal(err)
				}
			}
			go func() {
				var s *mpc.Session
				run := func() ([][]byte, error) {
					digest, _ := plan.Digest()
					transport := &mpcTransport{f, plan.Owners, relay}
					journal := &mpcJournal{f, plan.Owners, digest}
					var backend mpc.Backend
					if os.Getenv("DSVERT_P5_BACKEND") == "dealer" {
						backend = &fixtureDealer{socket: os.Getenv("DSVERT_P5_DEALER_SOCKET"), count: batch}
					} else {
						backend = mpc.NewMASCOTForPlan(plan, transport, journal)
						switch os.Getenv("DSVERT_P5_BITS") {
						case "edabits":
							backend = mpc.NewMASCOTEdaBits(transport, journal)
						case "arithmetic":
							backend = mpc.NewMASCOT(transport, journal)
						case "", "auto":
						default:
							return nil, errors.New("unknown synthetic bit backend")
						}
					}
					backend = &fixtureTimedBackend{Backend: backend, costs: backendCosts}
					var e error
					s, e = mpc.NewOnline(plan, f.self.Body.Key, transport, journal, backend)
					if e != nil {
						return nil, e
					}
					if p, ok := backend.(interface{ PreprocessTriples([]string) error }); ok && (primitive == "" || primitive == "product") {
						ids := make([]string, batch)
						for h, name := range plan.Releases {
							ids[h] = "mul/" + name
						}
						if e = p.PreprocessTriples(ids); e != nil {
							return nil, e
						}
					}
					if primitive != "" && primitive != "product" {
						return fixtureNumericRun(s, plan, primitive, batch, f.self.Body.Key, backendCosts)
					}
					if e = s.Begin("online"); e != nil {
						return nil, e
					}
					var x, y []*big.Int
					if f.self.Body.Key == plan.Owners[0] {
						x = []*big.Int{big.NewInt(-13)}
					}
					if f.self.Body.Key == plan.Owners[len(plan.Owners)-1] {
						y = []*big.Int{big.NewInt(7)}
					}
					a, e := s.Input(plan.Owners[0], "x", x)
					if e != nil {
						return nil, e
					}
					b, e := s.Input(plan.Owners[len(plan.Owners)-1], "y", y)
					if e != nil {
						return nil, e
					}
					aa, bb := make([]mpc.Share, batch), make([]mpc.Share, batch)
					for i := range aa {
						aa[i] = a[0]
						bb[i] = b[0]
					}
					if _, e = s.MulMany(plan.Releases, aa, bb); e != nil {
						return nil, e
					}
					if e = s.Check("online"); e != nil {
						return nil, e
					}
					return s.Release(plan.Releases)
				}
				shares, e := run()
				if e != nil {
					fmt.Fprintln(os.Stderr, "P5_FIXTURE", e)
				}
				if s != nil {
					if e != nil {
						s.Abort()
					}
					s.Close()
				}
				done <- mpcRun{shares, e}
			}()
		case "feed":
			if pending == nil {
				response.Error = "no pending fixture round"
				break
			}
			pending.reply <- command.Messages
			pending = nil
		case "poll":
			if terminal != nil {
				response = *terminal
				break
			}
			if pending == nil {
				select {
				case r := <-rounds:
					pending = &r
					roundCount++
					for _, message := range r.out {
						envelope += uint64(len(message))
						var p packet
						if err := untoken(message, &p); err == nil {
							raw += uint64(len(p.Data) - 16)
						}
					}
				case result := <-done:
					response.Phase = "complete"
					response.Shares = result.shares
					if result.err != nil {
						response.Phase = "failed"
						response.Error = "synthetic MPC batch failed"
					}
					response.RawBytes = raw
					response.EnvelopeBytes = envelope
					response.Rounds = roundCount
					response.BackendCosts = backendCosts
					response.Prime = plan.Prime
					prime, _ := new(big.Int).SetString(plan.Prime, 10)
					response.FieldBits = prime.BitLen()
					response.FieldProfile = "literal"
					if fieldSized {
						response.FieldProfile = "sized"
					}
					response.BitBackend = os.Getenv("DSVERT_P5_BITS")
					if response.BitBackend == "" || response.BitBackend == "auto" {
						response.BitBackend = mpc.DefaultBitBackend(plan)
					}
					response.MemoryBytes = plan.MemoryBytes
					response.Fraction = fixtureFraction()
					_, response.WarmSteps = fixtureWarmBand()
					terminal = &response
				default:
				}
			}
			if pending != nil {
				response = fixtureReply{Phase: "round", Step: pending.step, Messages: pending.out}
			}
		case "abort":
			once.Do(func() { close(cancel) })
			response.Phase = "aborted"
		default:
			response.Error = "unknown fixture action"
		}
		if err = encoder.Encode(response); err != nil {
			return
		}
	}
}
