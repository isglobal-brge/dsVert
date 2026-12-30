package main

// People matching with three or more owners: PSImple (Ben-Efraim, Nissenbaum,
// Omri, Paskin-Cherniavsky, AsiaCCS 2022), Figure 5 with the approximate random
// K-out-of-N OT of Figures 4 and 10, as multi-owner specification draft 2,
// steps 13-17, places it in dsVert.
//
// Every owner leads one run (the paper's P0), runs follow one another with
// fresh randomness, and in each run only the leader learns the common set.
// Inside a run the order is the figure's: the coin toss, both approximate OTs
// with every non-leader and the zero shares (offline), then the permutations,
// the re-randomised filters and the leader's output (online). An owner starts
// its online steps when all of its own offline steps are complete.
//
// Memory stays bounded whatever the number of owners or people. Nothing of
// the filter's size is held: every owner treats the filter positions in
// chunks (permutations, then filters, in lockstep with the leader) and keeps
// one codeword per own item, the codeword being linear in the filter. A
// receiver draws its permutation chunk by chunk, uniformly among the
// injections that Figure 4 allows, and sends it in OT order. A sender keeps its
// random strings when the leader's m - 1 sets of them fit psiRowBudget;
// otherwise the receiver sends its committed matrix rows again with the
// permutation and the sender recomputes the strings, binding the rows to the
// offline matrix with secret polynomial fingerprints (a changed row passes
// with probability below N_OT / 2^128).
//
// Every message travels through the client inside the federation's
// authenticated, plan-bound packets (federation.seal/open): sender, recipient,
// step and number are bound, so a changed, replayed or misdirected packet does
// not open. Large messages are produced tile by tile when the client asks for
// them. Any failure to open a packet, any malformed authenticated content and
// any failed check records an incident with the sender and ends the session.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"

	checked "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/ot"
	"github.com/markkurossi/mpc/ot"
)

// The largest owner state must stay below psiMemory, and while matching the
// worker's Go heap is held below psiHeapLimit (never above a stricter limit
// set for the process), so that a server with 2 GB keeps room for R.
const (
	psiPermEntries = 1 << 16
	psiFilterTile  = 1 << 16
	psiMemory      = 1280 << 20
	psiHeapLimit   = 1536 << 20
)

// Sizes that adapt by themselves; tests lower them to reach every path.
var (
	// Filter positions that every owner holds at once.
	psiChunkMax = 1 << 22
	// Senders keep their strings while the leader's (m - 1)·16·N_OT bytes fit.
	psiRowBudget = 1 << 30
)

// Test hooks: every authenticated plaintext an owner receives, and a leader's
// codewords of its own items in GBF_0 (before the filters) with the run's hash.
var psiObserve func(owner, from int, step string, plain []byte)
var psiObserveOutput func(owner int, base []ot.Label, h psiHash, items [][]byte)

type psiOut struct {
	to   int
	step string
	data []byte
	next func() ([]byte, bool, error)
}

type psiSession struct {
	limit    int64
	f        *federation
	keys     []string
	me       int
	items    [][]byte
	sizes    map[int]int
	par      psiParams
	resend   bool
	size     int
	chunks   int
	run      int
	cur      *psiRun
	queue    []psiOut
	common   []int
	finished bool
}

type psiRun struct {
	r, leader int
	secret    [32]byte
	commits   map[int][]byte
	opens     map[int][]byte
	opened    bool
	hash      *psiHash
	bf        psiBits
	execs     []*psiExec
	mine      map[int][]byte
	theirs    map[int][]byte
	online    bool
	chunk     int
	buf       []ot.Label
	cw        []ot.Label
	p1        bool
	fill      *psiFill
	asked     int
	streamed  int
	filters   map[int]int
	sent      bool
}

type psiExec struct {
	name     string
	peer     int
	receiver bool
	tiles    int
	// receiver
	rb       *psiBaseReceiver
	choice   psiBits
	padding  []*checked.ReceiverTile
	opened   []uint32
	cont     bool
	sampler  *psiSampler
	queued   int
	streamed int
	// sender
	sb      *psiBaseSender
	inC     psiBits
	m0, m1  []ot.Label
	got     int
	checked bool
	fp      *psiPrint
	chunk   int
	entries int
	placed  int
	nextJ   int
	seen    psiBits
	gTile   int
	g       []ot.Label
	// both: every chunk sent (receiver) or received and verified (sender)
	done bool
}

func (s *psiSession) leaderOf(r int) int { return r }
func (s *psiSession) step(r int, name string) string {
	return "psi/" + strconv.Itoa(r) + "/" + name
}
func (s *psiSession) send(to int, step string, data []byte) {
	s.queue = append(s.queue, psiOut{to: to, step: step, data: data})
}
func (s *psiSession) stream(to int, step string, next func() ([]byte, bool, error)) {
	s.queue = append(s.queue, psiOut{to: to, step: step, next: next})
}
func (s *psiSession) others() []int {
	out := []int{}
	for i := range s.keys {
		if i != s.me {
			out = append(out, i)
		}
	}
	return out
}

func newPSISession(f *federation, items [][]byte) (*psiSession, error) {
	keys := f.keys()
	if len(keys) < 3 {
		return nil, errors.New("PSImple matching needs three or more owners")
	}
	s := &psiSession{f: f, keys: keys, me: f.position(f.self.Body.Key), items: items, sizes: map[int]int{}, run: -1}
	if s.limit = debug.SetMemoryLimit(-1); s.limit > psiHeapLimit {
		debug.SetMemoryLimit(psiHeapLimit)
	}
	s.sizes[s.me] = len(items)
	var size [8]byte
	binary.LittleEndian.PutUint64(size[:], uint64(len(items)))
	for _, j := range s.others() {
		s.send(j, "psi/size", size[:])
	}
	return s, nil
}

// psiResend says whether receivers send their matrix rows again.
func psiResend(p psiParams, owners int) bool { return (owners-1)*16*p.NOT > psiRowBudget }

// psiMemoryNeed is the largest owner state: the leader's kept sender strings
// (when rows are not sent again), its per-execution bit sets and opened
// strings, one chunk with its draws, the codewords of its own items and, at a
// non-leader, the re-randomised filter's marks.
func psiMemoryNeed(p psiParams, owners int) int {
	chunk := min(p.NBF, psiChunkMax)
	// Per non-leader the leader receives (choice and free bits, Fenwick counts,
	// opened list) and sends (opened strings, opened bits).
	pair := p.NOT/4 + p.NOT/64 + 4*p.Ncc + 16*p.Ncc + p.NOT/8
	if !psiResend(p, owners) {
		pair += 16*p.NOT + p.NOT/8
	}
	return 24*chunk + p.NBF/8 + 64*p.N + (owners-1)*pair
}

// The digest that every owner commits to with its coin: the roster, the
// declared sizes, the parameters taken from the largest and the layout.
func (s *psiSession) agreement() []byte {
	sizes := make([]int, len(s.keys))
	for i := range sizes {
		sizes[i] = s.sizes[i]
	}
	d := sha256.Sum256(append([]byte("dsVert PSImple agreement v2\x00"), canonical(struct {
		Context      []byte
		Keys         []string
		Sizes        []int
		Params       psiParams
		Resend       bool
		Chunk, Tiles int
	}{s.f.context, s.keys, sizes, s.par, s.resend, s.size, psiTileRows})...))
	return d[:]
}

func (s *psiSession) startRun(r int) error {
	s.run = r
	if r == len(s.keys) {
		s.cur = nil
		s.finished = true
		return nil
	}
	run := &psiRun{r: r, leader: s.leaderOf(r), commits: map[int][]byte{}, opens: map[int][]byte{}, mine: map[int][]byte{}, theirs: map[int][]byte{}, filters: map[int]int{}}
	run.cw = make([]ot.Label, len(s.items))
	s.cur = run
	if _, err := rand.Read(run.secret[:]); err != nil {
		return errors.New("Secure randomness is unavailable")
	}
	commit := s.commitment(r, s.me, run.secret[:])
	run.commits[s.me] = commit
	for _, j := range s.others() {
		s.send(j, s.step(r, "commit"), append(append([]byte(nil), commit...), s.agreement()...))
	}
	// Executions of this run: (A) the leader receives from j, (B) j receives
	// from the leader. Non-leaders take part only in their own two. They start
	// once the coin toss is complete (Figure 5, step 1 before steps 2 and 3).
	for _, j := range s.others() {
		if s.me != run.leader && j != run.leader {
			continue
		}
		other := j
		if s.me != run.leader {
			other = s.me
		}
		for _, role := range []string{"A", "B"} {
			e := &psiExec{name: strconv.Itoa(other) + role, peer: j, gTile: -1}
			e.receiver = (role == "A") == (s.me == run.leader)
			run.execs = append(run.execs, e)
		}
	}
	return nil
}

// Figure 5, steps 2 and 3: both approximate OTs with every non-leader (as
// receiver here; the sender answers the receiver's first message) and the
// zero shares among the non-leaders.
func (s *psiSession) offline(run *psiRun) error {
	for _, e := range run.execs {
		if e.receiver {
			if err := s.receiverStart(run, e); err != nil {
				return err
			}
		}
	}
	if s.me != run.leader {
		for _, l := range s.others() {
			if l == run.leader {
				continue
			}
			seed := make([]byte, 16)
			if _, err := rand.Read(seed); err != nil {
				return errors.New("Secure randomness is unavailable")
			}
			run.mine[l] = seed
			s.send(l, s.step(run.r, "share"), seed)
		}
	}
	return nil
}

func (s *psiSession) commitment(r, owner int, secret []byte) []byte {
	h := sha256.New()
	h.Write([]byte("dsVert PSImple coin v1\x00"))
	h.Write(s.f.context)
	fmt.Fprintf(h, "|%d|%s|", r, s.keys[owner])
	h.Write(secret)
	return h.Sum(nil)
}

func (s *psiSession) domain(run *psiRun, e *psiExec, tile int) string {
	return "dsVert PSImple v1|" + hex.EncodeToString(s.f.context) + "|" + strconv.Itoa(run.r) + "|" + e.name + "|" + strconv.Itoa(tile)
}

func (s *psiSession) tileRows(t int) int { return min(psiTileRows, s.par.NOT-t*psiTileRows) }
func (s *psiSession) tileCount() int     { return (s.par.NOT + psiTileRows - 1) / psiTileRows }
func (s *psiSession) width() int         { return bits.Len(uint(s.par.NOT - 1)) }
func (s *psiSession) placeWidth() int    { return bits.Len(uint(s.par.NBF)) }
func (s *psiSession) bounds(c int) (int, int) {
	return c * s.size, min((c+1)*s.size, s.par.NBF)
}
func (s *psiSession) unused() int { return s.par.NOT - s.par.Ncc - s.par.NBF }

// Exactly `need` of `total` positions, uniformly, in increasing order.
func psiSample(prg *psiPRG, total, need int) psiBits {
	out := newPSIBits(total)
	for i := 0; i < total && need > 0; i++ {
		if int(psiBelow(prg, uint64(total-i))) < need {
			out.set(i)
			need--
		}
	}
	return out
}

func psiBelow(prg *psiPRG, n uint64) uint64 {
	limit := ^uint64(0) - (^uint64(0)%n+1)%n
	for {
		l := prg.label()
		if l.D0 <= limit {
			return l.D0 % n
		}
	}
}

func (s *psiSession) tileChoices(e *psiExec, t int) []bool {
	rows := s.tileRows(t)
	out := make([]bool, rows)
	for i := 0; i < rows; i++ {
		out[i] = e.choice.get(t*psiTileRows + i)
	}
	return out
}

// Figure 4, step 1, receiver: N1OT ones among N_OT choices, base OT setup.
func (s *psiSession) receiverStart(run *psiRun, e *psiExec) error {
	prg, err := newPSIPRG()
	if err != nil {
		return err
	}
	e.choice = psiSample(prg, s.par.NOT, s.par.N1OT)
	e.padding = make([]*checked.ReceiverTile, s.tileCount())
	for t := range e.padding {
		e.padding[t], err = checked.NewReceiverTile()
		if err != nil {
			return err
		}
	}
	rb, message, err := psiBaseStart()
	if err != nil {
		return err
	}
	e.rb = rb
	s.send(e.peer, s.step(run.r, e.name+"/base1"), message)
	return nil
}

func (s *psiSession) exec(run *psiRun, name string, peer int, receiver bool) (*psiExec, error) {
	for _, e := range run.execs {
		if e.name == name && e.peer == peer && e.receiver == receiver {
			return e, nil
		}
	}
	return nil, errors.New("Unexpected matching message")
}

// receive handles one authenticated packet. Every error it returns is an
// incident with the sender, unless it is a psiPlain refusal.
func (s *psiSession) receive(from int, step string, plain []byte) error {
	if psiObserve != nil {
		psiObserve(s.me, from, step, plain)
	}
	if step == "psi/size" {
		if _, seen := s.sizes[from]; seen || s.run != -1 || len(plain) != 8 {
			return errors.New("Unexpected matching size")
		}
		n := binary.LittleEndian.Uint64(plain)
		if n < 1 || n > 1<<24 {
			return errors.New("Invalid declared matching size")
		}
		s.sizes[from] = int(n)
		if len(s.sizes) == len(s.keys) {
			largest := 0
			for _, v := range s.sizes {
				largest = max(largest, v)
			}
			p, err := psimpleParameters(largest)
			if err != nil {
				return psiPlain{err}
			}
			if need := psiMemoryNeed(p, len(s.keys)); need > psiMemory {
				return psiPlain{fmt.Errorf("Matching %d people across %d owners needs about %.1f GB on one server, above its %.1f GB budget", largest, len(s.keys), float64(need)/1e9, float64(psiMemory)/1e9)}
			}
			s.par = p
			s.resend = psiResend(p, len(s.keys))
			s.size = min(p.NBF, psiChunkMax)
			s.chunks = (p.NBF + s.size - 1) / s.size
			return s.startRun(0)
		}
		return nil
	}
	parts := strings.SplitN(step, "/", 4)
	if len(parts) < 3 || parts[0] != "psi" || s.cur == nil || parts[1] != strconv.Itoa(s.cur.r) {
		return errors.New("Unexpected matching step")
	}
	run := s.cur
	switch parts[2] {
	case "commit":
		return s.onCommit(run, from, plain)
	case "open":
		return s.onOpen(run, from, plain)
	case "share":
		if s.me == run.leader || from == run.leader || len(plain) != 16 || run.theirs[from] != nil {
			return errors.New("Unexpected zero share")
		}
		run.theirs[from] = append([]byte(nil), plain...)
		return s.advance(run)
	case "go":
		if s.me == run.leader || from != run.leader || len(plain) != 4 || int(binary.LittleEndian.Uint32(plain)) != run.asked || run.asked >= s.chunks {
			return errors.New("Unexpected filter request")
		}
		run.asked++
		return s.advance(run)
	case "filter":
		return s.onFilter(run, from, plain)
	case "done":
		if s.me == run.leader || from != run.leader || len(plain) != 0 || !run.sent {
			return errors.New("Unexpected end of a matching run")
		}
		s.cur = nil
		debug.FreeOSMemory()
		return s.startRun(run.r + 1)
	}
	if len(parts) != 4 {
		return errors.New("Unexpected matching step")
	}
	name, msg := parts[2], parts[3]
	if len(name) < 2 {
		return errors.New("Unexpected matching step")
	}
	other, err := strconv.Atoi(name[:len(name)-1])
	if err != nil || other < 0 || other >= len(s.keys) || other == run.leader {
		return errors.New("Unexpected matching step")
	}
	if (s.me == run.leader) == (from == run.leader) || (s.me != run.leader && other != s.me) || (s.me == run.leader && other != from) {
		return errors.New("Unexpected matching step")
	}
	role := name[len(name)-1:]
	if role != "A" && role != "B" {
		return errors.New("Unexpected matching step")
	}
	// I receive in A when I lead, in B when I do not.
	receiver := (role == "A") == (s.me == run.leader)
	e, err := s.exec(run, name, from, receiver)
	if err != nil {
		return err
	}
	switch {
	case !receiver && msg == "base1":
		return s.onBase1(run, e, plain)
	case receiver && msg == "base2":
		return s.onBase2(run, e, plain)
	case !receiver && msg == "base3":
		if e.sb == nil || e.sb.base != nil {
			return errors.New("Unexpected base OT ciphertexts")
		}
		return e.sb.finish(plain)
	case !receiver && msg == "ext":
		return s.onTile(run, e, plain)
	case receiver && msg == "challenge":
		return s.onChallenge(run, e, plain)
	case !receiver && msg == "response":
		return s.onResponse(run, e, plain)
	case receiver && msg == "continue":
		if e.cont || e.opened == nil || len(plain) != 1 || plain[0] != 1 {
			return errors.New("Unexpected cut-and-choose reply")
		}
		e.cont = true
		return s.advance(run)
	case !receiver && msg == "perm":
		return s.onPerm(run, e, plain)
	}
	return errors.New("Unexpected matching step")
}

// psiPlain marks failures that are not incidents (they end the alignment with
// a plain message).
type psiPlain struct{ error }

func (e psiPlain) Unwrap() error { return e.error }

func (s *psiSession) onCommit(run *psiRun, from int, plain []byte) error {
	if len(plain) != 64 || run.commits[from] != nil {
		return errors.New("Unexpected coin commitment")
	}
	if !bytes.Equal(plain[32:], s.agreement()) {
		return psiPlain{errors.New("The owners disagree on the declared sizes or the matching parameters; update dsVert on every server")}
	}
	run.commits[from] = append([]byte(nil), plain[:32]...)
	if len(run.commits) == len(s.keys) && !run.opened {
		run.opened = true
		digest := s.commitDigest(run)
		for _, j := range s.others() {
			s.send(j, s.step(run.r, "open"), append(append([]byte(nil), run.secret[:]...), digest...))
		}
		run.opens[s.me] = append([]byte(nil), run.secret[:]...)
	}
	return nil
}

func (s *psiSession) commitDigest(run *psiRun) []byte {
	h := sha256.New()
	h.Write([]byte("dsVert PSImple commitments v1\x00"))
	for i := range s.keys {
		h.Write(run.commits[i])
	}
	return h.Sum(nil)
}

// Figure 5, step 1: the seed of the filter's hash functions, once every owner
// has opened the coin it committed to, and all saw the same commitments.
func (s *psiSession) onOpen(run *psiRun, from int, plain []byte) error {
	if len(plain) != 64 || !run.opened || run.opens[from] != nil {
		return errors.New("Unexpected coin opening")
	}
	if !bytes.Equal(s.commitment(run.r, from, plain[:32]), run.commits[from]) || !bytes.Equal(plain[32:], s.commitDigest(run)) {
		return errors.New("A coin opening does not match its commitment")
	}
	run.opens[from] = append([]byte(nil), plain[:32]...)
	if len(run.opens) < len(s.keys) {
		return nil
	}
	h := sha256.New()
	h.Write([]byte("dsVert PSImple seed v1\x00"))
	h.Write(s.f.context)
	fmt.Fprintf(h, "|%d|", run.r)
	for i := range s.keys {
		h.Write(run.opens[i])
	}
	run.hash = &psiHash{k: s.par.K, nbf: s.par.NBF}
	copy(run.hash.seed[:], h.Sum(nil))
	bf, err := psiBloom(*run.hash, s.items, s.par.N)
	if err != nil {
		return err
	}
	run.bf = bf
	return s.offline(run)
}

// Figure 4, step 1, sender: base OT choices, its secret challenge set C and the
// secret points of its fingerprints.
func (s *psiSession) onBase1(run *psiRun, e *psiExec, plain []byte) error {
	if e.sb != nil {
		return errors.New("Unexpected base OT setup")
	}
	sb, message, err := psiBaseChoose(plain)
	if err != nil {
		return err
	}
	e.sb = sb
	prg, err := newPSIPRG()
	if err != nil {
		return err
	}
	e.inC = psiSample(prg, s.par.NOT, s.par.Ncc)
	e.m0 = make([]ot.Label, 0, s.par.Ncc)
	if !s.resend {
		e.m1 = make([]ot.Label, s.par.NOT)
	}
	e.fp = newPSIPrint(prg)
	s.send(e.peer, s.step(run.r, e.name+"/base2"), message)
	return nil
}

func (s *psiSession) onBase2(run *psiRun, e *psiExec, plain []byte) error {
	if e.rb == nil || e.tiles != 0 {
		return errors.New("Unexpected base OT choices")
	}
	message, err := e.rb.encrypt(plain)
	if err != nil {
		return err
	}
	s.send(e.peer, s.step(run.r, e.name+"/base3"), message)
	step := s.step(run.r, e.name+"/ext")
	s.stream(e.peer, step, func() ([]byte, bool, error) {
		t := e.tiles
		_, u, err := psiExtendTile(e.rb, e.padding[t], s.tileChoices(e, t), s.domain(run, e, t))
		if err != nil {
			return nil, false, err
		}
		e.tiles++
		return u, e.tiles < s.tileCount(), nil
	})
	return nil
}

// Extension tiles at the sender: KOS check, then the opened strings, the kept
// strings or the fingerprints of the rows, in OT order.
func (s *psiSession) onTile(run *psiRun, e *psiExec, plain []byte) error {
	if e.sb == nil || e.sb.base == nil || e.got >= s.tileCount() {
		return errors.New("Unexpected OT extension tile")
	}
	t := e.got
	rows := s.tileRows(t)
	q, err := psiCheckTile(e.sb, plain, rows, s.domain(run, e, t))
	if err != nil {
		return err
	}
	var u []ot.Label
	if s.resend {
		u = psiRowsOfU(plain[:len(plain)-32], rows)
	}
	for i, label := range q {
		j := t*psiTileRows + i
		a, b := e.fp.step()
		if e.inC.get(j) {
			e.m0 = append(e.m0, psiSenderZero(label, j))
			continue
		}
		e.fp.wantG = psiAdd(e.fp.wantG, b)
		if s.resend {
			e.fp.wantF = psiAdd(e.fp.wantF, psiMul(a, psiGF(u[i])))
		} else {
			e.m1[j] = psiSenderOne(e.sb, label, j)
		}
	}
	e.got++
	if e.got == s.tileCount() {
		// Figure 4, step 2: the challenge, only once the receiver is bound.
		w := s.width()
		out := make([]byte, (s.par.Ncc*w+7)/8)
		pos := 0
		for j := 0; j < s.par.NOT; j++ {
			if e.inC.get(j) {
				psiPut(out, pos, w, uint64(j))
				pos += w
			}
		}
		if s.resend {
			e.inC = nil
		}
		s.send(e.peer, s.step(run.r, e.name+"/challenge"), out)
	}
	return nil
}

// psiPadded says whether bits past the first n of b are set.
func psiPadded(b []byte, n int) bool {
	return len(b) != (n+7)/8 || n&7 != 0 && b[len(b)-1]>>uint(n&7) != 0
}

func psiPut(b []byte, pos, w int, v uint64) {
	for i := 0; i < w; i++ {
		if v>>uint(i)&1 == 1 {
			b[(pos+i)>>3] |= 1 << uint((pos+i)&7)
		}
	}
}

func psiGet(b []byte, pos, w int) uint64 {
	var v uint64
	for i := 0; i < w; i++ {
		v |= uint64(b[(pos+i)>>3]>>uint((pos+i)&7)&1) << uint(i)
	}
	return v
}

// Figure 4, step 3, receiver: the opened OTs with choice 0 and the XOR of their
// strings, recomputed from the extension.
func (s *psiSession) onChallenge(run *psiRun, e *psiExec, plain []byte) error {
	w := s.width()
	if e.opened != nil || e.tiles != s.tileCount() || len(plain) != (s.par.Ncc*w+7)/8 {
		return errors.New("Unexpected cut-and-choose challenge")
	}
	opened := make([]uint32, s.par.Ncc)
	for i := range opened {
		v := psiGet(plain, i*w, w)
		if v >= uint64(s.par.NOT) || (i > 0 && uint32(v) <= opened[i-1]) {
			return errors.New("The cut-and-choose challenge is not a set of the agreed size")
		}
		opened[i] = uint32(v)
	}
	if pad := plain[len(plain)-1] >> uint((s.par.Ncc*w)&7); (s.par.Ncc*w)&7 != 0 && pad != 0 {
		return errors.New("The cut-and-choose challenge is not a set of the agreed size")
	}
	zero := make([]byte, (s.par.Ncc+7)/8)
	var proof ot.Label
	next := 0
	for t := 0; t < s.tileCount() && next < len(opened); t++ {
		if int(opened[next]) >= (t+1)*psiTileRows {
			continue
		}
		labels, err := psiTileLabels(e.rb, e.padding[t], s.tileChoices(e, t), s.domain(run, e, t))
		if err != nil {
			return err
		}
		for ; next < len(opened) && int(opened[next]) < (t+1)*psiTileRows; next++ {
			j := int(opened[next])
			if !e.choice.get(j) {
				zero[next>>3] |= 1 << uint(next&7)
				proof.Xor(psiReceiverString(labels[j-t*psiTileRows], j, false))
			}
		}
	}
	e.opened = opened
	var b ot.LabelData
	s.send(e.peer, s.step(run.r, e.name+"/response"), append(zero, proof.Bytes(&b)...))
	return nil
}

// Figure 10, step 3, sender: abort when too many ones were opened or the
// receiver cannot show the strings of its zeros; "continue" otherwise.
func (s *psiSession) onResponse(run *psiRun, e *psiExec, plain []byte) error {
	size := (s.par.Ncc + 7) / 8
	if e.checked || e.got != s.tileCount() || len(plain) != size+16 {
		return errors.New("Unexpected cut-and-choose response")
	}
	if s.par.Ncc&7 != 0 && plain[size-1]>>uint(s.par.Ncc&7) != 0 {
		return errors.New("Unexpected cut-and-choose response")
	}
	zeros := 0
	var want ot.Label
	for i := 0; i < s.par.Ncc; i++ {
		if plain[i>>3]>>uint(i&7)&1 == 1 {
			zeros++
			want.Xor(e.m0[i])
		}
	}
	var proof ot.Label
	proof.SetBytes(plain[size:])
	if s.par.Ncc-zeros > s.par.MaxOnes || !want.Equal(proof) {
		return errors.New("The cut-and-choose check failed")
	}
	e.checked = true
	e.m0 = nil
	s.send(e.peer, s.step(run.r, e.name+"/continue"), []byte{1})
	return s.advance(run)
}

func (s *psiSession) buffer(run *psiRun) []ot.Label {
	if run.buf == nil {
		run.buf = make([]ot.Label, s.size)
	}
	return run.buf
}

func (s *psiSession) offlineDone(run *psiRun) bool {
	if run.hash == nil {
		return false
	}
	for _, e := range run.execs {
		if e.receiver && !e.cont || !e.receiver && !e.checked {
			return false
		}
	}
	return true
}

// The receiver of exec e may send chunk c once the leader has reached it: the
// leader always, a non-leader when the leader's own chunk c is arriving.
func (s *psiSession) mayStream(run *psiRun, e *psiExec) bool {
	if s.me == run.leader || run.chunk == 0 {
		return true
	}
	for _, x := range run.execs {
		if !x.receiver && (x.chunk > run.chunk || x.chunk == run.chunk && x.entries > 0) {
			return true
		}
	}
	return false
}

func (s *psiSession) chunkDone(run *psiRun) bool {
	for _, e := range run.execs {
		if e.receiver && e.streamed <= run.chunk || !e.receiver && e.chunk <= run.chunk {
			return false
		}
	}
	return true
}

// fold adds a chunk of the filter to the codewords of the owner's own items.
func (s *psiSession) fold(run *psiRun, c int) {
	p0, p1 := s.bounds(c)
	buf := s.buffer(run)
	var idx []uint32
	for i, item := range s.items {
		idx = run.hash.indices(item, idx)
		for _, r := range idx {
			if int(r) >= p0 && int(r) < p1 {
				run.cw[i].Xor(buf[int(r)-p0])
			}
		}
	}
	clear(buf)
}

// advance moves the run on as far as the owner's state allows.
func (s *psiSession) advance(run *psiRun) error {
	if !run.online && s.offlineDone(run) {
		run.online = true
		for _, e := range run.execs {
			if e.receiver {
				e.sampler = newPSISampler(e.choice, e.opened, s.par.NOT)
			}
		}
	}
	if !run.online {
		return nil
	}
	// Online, first part: permutation chunks in lockstep, folded one by one.
	for run.chunk < s.chunks {
		for _, e := range run.execs {
			if e.receiver && e.queued == run.chunk && s.mayStream(run, e) {
				s.permStream(run, e, run.chunk)
				e.queued++
			}
		}
		if !s.chunkDone(run) {
			return nil
		}
		s.fold(run, run.chunk)
		run.chunk++
	}
	for _, e := range run.execs {
		if !e.done {
			return nil
		}
	}
	if !run.p1 {
		run.p1 = true
		if s.me == run.leader {
			if psiObserveOutput != nil {
				psiObserveOutput(s.me, append([]ot.Label(nil), run.cw...), *run.hash, s.items)
			}
			s.ask(run, 0)
		}
	}
	if s.me == run.leader {
		return nil
	}
	// Non-leader, second part: steps 6 and 7, re-randomised over the owner's
	// own items with the zero shares added, one chunk per request.
	if run.fill == nil {
		if len(run.theirs) != len(s.keys)-2 {
			return nil
		}
		fill, err := psiReRandomise(*run.hash, s.items, run.cw, s.par.NBF)
		if err != nil {
			return psiPlain{err}
		}
		run.fill, run.cw, run.buf = fill, nil, nil
	}
	for run.streamed < run.asked {
		s.filterStream(run, run.streamed)
		run.streamed++
	}
	run.sent = run.streamed == s.chunks
	return nil
}

func (s *psiSession) ask(run *psiRun, c int) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], uint32(c))
	for _, j := range s.others() {
		s.send(j, s.step(run.r, "go"), b[:])
	}
	run.asked = c
	clear(run.filters)
}

// Figure 4, step 4, receiver, one chunk: draws pi on the chunk's positions,
// adds its own strings m*_{pi(r)} to the chunk (regenerating its tiles in OT
// order) and sends pi. Senders that keep their strings get pi in position
// order, one OT index per position. Otherwise pi goes in increasing OT index,
// as pairs (OT index, position) with the matrix rows, and the last chunk also
// lists the unopened OTs that pi leaves unused, so that the sender can check
// its fingerprints. Every message length follows from the parameters alone.
func (s *psiSession) permStream(run *psiRun, e *psiExec, c int) {
	type pair struct{ j, r uint32 }
	var pairs []pair
	var js []uint32
	pos := 0
	p0, p1 := s.bounds(c)
	wj, wr := s.width(), s.placeWidth()
	s.stream(e.peer, s.step(run.r, e.name+"/perm"), func() ([]byte, bool, error) {
		if pairs == nil {
			prg, err := newPSIPRG()
			if err != nil {
				return nil, false, err
			}
			pairs = make([]pair, 0, p1-p0)
			for r := p0; r < p1; r++ {
				j, ok := e.sampler.take(prg, run.bf.get(r))
				if !ok {
					return nil, false, psiPlain{errors.New("Too few random OTs of one choice for this filter; match people again")}
				}
				pairs = append(pairs, pair{uint32(j), uint32(r)})
			}
			if !s.resend {
				js = make([]uint32, len(pairs))
				for i, p := range pairs {
					js[i] = p.j
				}
			} else if c == s.chunks-1 {
				for _, j := range e.sampler.rest() {
					pairs = append(pairs, pair{j, uint32(s.par.NBF)})
				}
			}
			slices.SortFunc(pairs, func(a, b pair) int { return int(a.j) - int(b.j) })
			if !s.resend {
				// Own strings now, in OT order; pi then leaves in position order.
				buf := s.buffer(run)
				tile := -1
				var labels []ot.Label
				for _, p := range pairs {
					j := int(p.j)
					if t := j / psiTileRows; t != tile {
						if labels, err = psiTileLabels(e.rb, e.padding[t], s.tileChoices(e, t), s.domain(run, e, t)); err != nil {
							return nil, false, err
						}
						tile = t
					}
					buf[int(p.r)-p0].Xor(psiReceiverString(labels[j-tile*psiTileRows], j, e.choice.get(j)))
				}
				pairs = []pair{}
			}
		}
		var out []byte
		var more bool
		if !s.resend {
			count := min(psiPermEntries, len(js)-pos)
			out = make([]byte, 12+(count*wj+7)/8)
			binary.LittleEndian.PutUint32(out[0:], uint32(c))
			binary.LittleEndian.PutUint32(out[4:], uint32(p0+pos))
			binary.LittleEndian.PutUint32(out[8:], uint32(count))
			for k := 0; k < count; k++ {
				psiPut(out[12:], k*wj, wj, uint64(js[pos+k]))
			}
			pos += count
			more = pos < len(js)
		} else {
			count := min(psiPermEntries, len(pairs)-pos)
			packed := (count*(wj+wr) + 7) / 8
			out = make([]byte, 12+packed+16*count)
			binary.LittleEndian.PutUint32(out[0:], uint32(c))
			binary.LittleEndian.PutUint32(out[4:], uint32(pos))
			binary.LittleEndian.PutUint32(out[8:], uint32(count))
			buf := s.buffer(run)
			var b ot.LabelData
			tile := -1
			var labels, rows []ot.Label
			for k := 0; k < count; k++ {
				p := pairs[pos+k]
				j := int(p.j)
				if t := j / psiTileRows; t != tile {
					var err error
					if labels, rows, err = psiTileReceiver(e.rb, e.padding[t], s.tileChoices(e, t), s.domain(run, e, t)); err != nil {
						return nil, false, err
					}
					tile = t
				}
				i := j - tile*psiTileRows
				if int(p.r) < s.par.NBF {
					buf[int(p.r)-p0].Xor(psiReceiverString(labels[i], j, e.choice.get(j)))
				}
				psiPut(out[12:], k*(wj+wr), wj, uint64(p.j))
				psiPut(out[12:], k*(wj+wr)+wj, wr, uint64(p.r))
				copy(out[12+packed+16*k:], rows[i].Bytes(&b))
			}
			pos += count
			more = pos < len(pairs)
		}
		if !more {
			pairs, js = []pair{}, nil
			e.streamed++
			if e.streamed == s.chunks {
				e.done = true
				for _, tile := range e.padding {
					tile.Clear()
				}
				e.rb, e.choice, e.padding, e.sampler = nil, nil, nil, nil
			}
		}
		return out, more, nil
	})
}

// The sender's side of a permutation chunk. A sender that keeps its strings
// checks that pi is an injection into the unopened OTs as it comes; otherwise
// it recomputes its strings from the rows sent again and, after the last
// chunk, checks that the OT indices were exactly the unopened ones and the
// rows those of the offline matrix.
func (s *psiSession) onPerm(run *psiRun, e *psiExec, plain []byte) error {
	if !e.checked || e.done || len(plain) < 12 {
		return errors.New("Unexpected permutation")
	}
	c, first, count := int(binary.LittleEndian.Uint32(plain)), int(binary.LittleEndian.Uint32(plain[4:])), int(binary.LittleEndian.Uint32(plain[8:]))
	p0, p1 := s.bounds(c)
	expect := p1 - p0
	if s.resend && c == s.chunks-1 {
		expect += s.unused()
	}
	wj, wr := s.width(), s.placeWidth()
	width := wj
	if s.resend {
		width += wr
	}
	packed := (count*width + 7) / 8
	size := 12 + packed
	if s.resend {
		size += 16 * count
	}
	start := p0
	if s.resend {
		start = 0
	}
	if c != e.chunk || first != start+e.entries || count < 1 || count > psiPermEntries ||
		e.entries+count > expect || len(plain) != size || psiPadded(plain[12:12+packed], count*width) {
		return errors.New("Invalid permutation tile")
	}
	if c != run.chunk {
		if err := s.advance(run); err != nil {
			return err
		}
		if c != run.chunk {
			return errors.New("Invalid permutation tile")
		}
	}
	if s.resend && e.entries == 0 {
		e.seen, e.nextJ = newPSIBits(p1-p0), 0
	}
	if !s.resend && e.seen == nil {
		e.seen = newPSIBits(s.par.NOT)
	}
	buf := s.buffer(run)
	for k := 0; k < count; k++ {
		j := int(psiGet(plain[12:], k*width, wj))
		if j >= s.par.NOT {
			return errors.New("The permutation is not an injection into the unopened OTs")
		}
		if !s.resend {
			// Position order: the OT must be unopened and not used before.
			if e.inC.get(j) || e.seen.get(j) {
				return errors.New("The permutation is not an injection into the unopened OTs")
			}
			e.seen.set(j)
			buf[first+k-p0].Xor(e.m1[j])
			continue
		}
		r := int(psiGet(plain[12:], k*width+wj, wr))
		if j < e.nextJ {
			return errors.New("The permutation is not an injection into the unopened OTs")
		}
		e.nextJ = j + 1
		a, b := e.fp.at(j)
		e.fp.gotG = psiAdd(e.fp.gotG, b)
		e.fp.count++
		var u ot.Label
		u.SetBytes(plain[12+packed+16*k:])
		e.fp.gotF = psiAdd(e.fp.gotF, psiMul(a, psiGF(u)))
		if t := j / psiTileRows; t != e.gTile {
			g, err := psiSenderTileG(e.sb, s.tileRows(t), s.domain(run, e, t))
			if err != nil {
				return err
			}
			e.g, e.gTile = g, t
		}
		switch {
		case r == s.par.NBF && c == s.chunks-1:
		case r >= p0 && r < p1 && !e.seen.get(r-p0):
			e.seen.set(r - p0)
			e.placed++
			buf[r-p0].Xor(psiSenderOneOfRow(e.sb, e.g[j-e.gTile*psiTileRows], u, j))
		default:
			return errors.New("The permutation is not an injection into the unopened OTs")
		}
	}
	e.entries += count
	if e.entries < expect {
		return s.advance(run)
	}
	if s.resend && e.placed != p1-p0 {
		return errors.New("The permutation misses filter positions")
	}
	e.chunk++
	e.entries, e.placed = 0, 0
	if s.resend {
		e.seen, e.nextJ = nil, 0
		e.fp.restart()
	}
	if e.chunk == s.chunks {
		if s.resend && (e.fp.count != s.par.NOT-s.par.Ncc || e.fp.gotG != e.fp.wantG || e.fp.gotF != e.fp.wantF) {
			return errors.New("The permutation or its rows differ from the committed OTs")
		}
		e.done = true
		e.m1, e.g, e.fp, e.inC, e.seen = nil, nil, nil, nil, nil
	}
	return s.advance(run)
}

// The non-leader's re-randomised filter, chunk by chunk, tile by tile.
func (s *psiSession) filterStream(run *psiRun, c int) {
	p0, p1 := s.bounds(c)
	pos := p0
	s.stream(run.leader, s.step(run.r, "filter"), func() ([]byte, bool, error) {
		end := min(pos+psiFilterTile, p1)
		tile := make([]ot.Label, end-pos)
		run.fill.tile(pos, tile)
		for _, l := range s.others() {
			if l == run.leader {
				continue
			}
			psiShareTile(run.mine[l], pos, tile)
			psiShareTile(run.theirs[l], pos, tile)
		}
		out := make([]byte, 16*len(tile))
		var b ot.LabelData
		for i, v := range tile {
			copy(out[16*i:], v.Bytes(&b))
		}
		pos = end
		return out, pos < p1, nil
	})
}

// Steps 8 and 9 at the leader, chunk by chunk: GBF* is GBF_0 plus every
// non-leader's filter, and an own item whose codeword vanishes is held by all.
func (s *psiSession) onFilter(run *psiRun, from int, plain []byte) error {
	if s.me != run.leader || !run.p1 || run.asked >= s.chunks {
		return errors.New("Unexpected garbled filter")
	}
	p0, p1 := s.bounds(run.asked)
	pos := p0 + run.filters[from]
	count := min(psiFilterTile, p1-pos)
	if count <= 0 || len(plain) != 16*count {
		return errors.New("Invalid garbled filter tile")
	}
	buf := s.buffer(run)
	for i := 0; i < count; i++ {
		var l ot.Label
		l.SetBytes(plain[16*i:])
		buf[pos-p0+i].Xor(l)
	}
	run.filters[from] += count
	for _, j := range s.others() {
		if run.filters[j] != p1-p0 {
			return nil
		}
	}
	s.fold(run, run.asked)
	if run.asked+1 < s.chunks {
		s.ask(run, run.asked+1)
		return nil
	}
	for i := range s.items {
		if run.cw[i].D0 == 0 && run.cw[i].D1 == 0 {
			s.common = append(s.common, i)
		}
	}
	run.sent = true
	for _, j := range s.others() {
		s.send(j, s.step(run.r, "done"), []byte{})
	}
	s.cur = nil
	debug.FreeOSMemory()
	return s.startRun(run.r + 1)
}

// pull returns sealed packets up to about budget bytes, producing tiles on
// demand and moving the run on when a stream completes part of it.
func (s *psiSession) pull(budget int) ([]string, []string, error) {
	var to, out []string
	size := 0
	for {
		for len(s.queue) > 0 && (size < budget || len(out) == 0) {
			q := &s.queue[0]
			data, more := q.data, false
			if q.next != nil {
				var err error
				if data, more, err = q.next(); err != nil {
					return nil, nil, err
				}
			}
			p, err := s.f.seal(s.keys[q.to], q.step, data)
			if err != nil {
				return nil, nil, err
			}
			to = append(to, s.keys[q.to])
			out = append(out, p)
			size += len(p)
			if !more {
				s.queue = s.queue[1:]
			}
		}
		if len(s.queue) == 0 {
			s.queue = nil
		}
		if s.cur == nil || size >= budget {
			return to, out, nil
		}
		queued := len(s.queue)
		if err := s.advance(s.cur); err != nil {
			return nil, nil, err
		}
		if len(s.queue) == queued {
			return to, out, nil
		}
	}
}

// relay delivers the client's packets in order and returns this owner's next
// packets. Failures to open or process a packet are incidents with its sender.
func (s *psiSession) relay(packets []string, budget int) ([]string, []string, error) {
	for _, token := range packets {
		var p packet
		if err := untoken(token, &p); err != nil {
			return nil, nil, s.incident(-1, errors.New("a relayed packet is unreadable"), err)
		}
		from := s.f.position(p.Sender)
		if from < 0 || from == s.me || !strings.HasPrefix(p.Step, "psi/") {
			return nil, nil, s.incident(-1, errors.New("a relayed packet names an unrecognised server or step"), nil)
		}
		plain, err := s.f.open(p.Sender, p.Step, token)
		if err != nil {
			return nil, nil, s.incident(from, errors.New("a relayed packet did not open (changed, replayed or misdelivered)"), err)
		}
		if err = s.receive(from, p.Step, plain); err != nil {
			var plainErr psiPlain
			if errors.As(err, &plainErr) {
				return nil, nil, plainErr.error
			}
			return nil, nil, s.incident(from, err, nil)
		}
	}
	to, out, err := s.pull(budget)
	if err != nil {
		var plainErr psiPlain
		if errors.As(err, &plainErr) {
			return nil, nil, plainErr.error
		}
	}
	return to, out, err
}

// close restores the worker's memory limit and drops the matching state.
func (s *psiSession) close() {
	s.queue, s.cur = nil, nil
	debug.SetMemoryLimit(s.limit)
	debug.FreeOSMemory()
}

// An incident locks this server with the sender (or with every peer when the
// sender is unknown) until its administrator clears it, as other consistency
// incidents do, and ends the session.
func (s *psiSession) incident(from int, summary, cause error) error {
	peers := []int{from}
	if from < 0 {
		peers = s.others()
	}
	reason := "people matching: " + summary.Error()
	if cause != nil {
		reason += ": " + cause.Error()
	}
	digest := sha256.Sum256(append([]byte("dsVert PSImple incident v1\x00"), s.f.context...))
	for _, j := range peers {
		c := &crossSession{f: s.f, peer: s.keys[j], digest: digest}
		if err := c.record(reason); err != nil {
			return err
		}
	}
	s.queue = nil
	s.cur = nil
	return fmt.Errorf("People matching stopped: %s; this server pair is locked until its administrator clears the incident", summary.Error())
}

// Step 17: the common set in the order of its salted hashes, the same on
// every server, and the alignment id that the owners confirm to each other.
func (s *psiSession) order() ([]int, string) {
	type entry struct {
		key  [32]byte
		item int
	}
	list := make([]entry, len(s.common))
	for i, item := range s.common {
		h := sha256.New()
		h.Write([]byte("dsVert row order v1\x00"))
		h.Write(s.f.context)
		var n [8]byte
		binary.LittleEndian.PutUint64(n[:], uint64(len(s.items[item])))
		h.Write(n[:])
		h.Write(s.items[item])
		copy(list[i].key[:], h.Sum(nil))
		list[i].item = item
	}
	slices.SortFunc(list, func(a, b entry) int { return bytes.Compare(a.key[:], b.key[:]) })
	d := sha256.New()
	d.Write([]byte("dsVert alignment v3\x00"))
	d.Write(s.f.context)
	order := make([]int, len(list))
	for i, e := range list {
		d.Write(e.key[:])
		order[i] = e.item
	}
	return order, hex.EncodeToString(d.Sum(nil))
}

// psiSampler draws pi of Figure 4, step 4, position by position: each draw is
// uniform among the unopened, unused OTs whose choice matches the filter bit,
// so pi is uniform among the injections the figure allows. Counts per block
// of 512 OTs in a Fenwick tree find the k-th candidate in logarithmic time.
type psiSampler struct {
	avail, choice psiBits
	tree          [2][]int32
	left          [2]int
}

func newPSISampler(choice psiBits, opened []uint32, total int) *psiSampler {
	p := &psiSampler{avail: newPSIBits(total), choice: choice}
	for j := 0; j < total; j++ {
		p.avail.set(j)
	}
	for _, j := range opened {
		p.avail[j>>6] &^= 1 << (j & 63)
	}
	blocks := (len(p.avail) + 7) / 8
	for b := 0; b < 2; b++ {
		p.tree[b] = make([]int32, blocks+1)
		for k := 0; k < blocks; k++ {
			n := p.count(k, b)
			p.left[b] += n
			p.tree[b][k+1] += int32(n)
			if up := (k + 1) + ((k + 1) & -(k + 1)); up <= blocks {
				p.tree[b][up] += p.tree[b][k+1]
			}
		}
	}
	return p
}

func (p *psiSampler) word(w, b int) uint64 {
	if b == 1 {
		return p.avail[w] & p.choice[w]
	}
	return p.avail[w] &^ p.choice[w]
}

func (p *psiSampler) count(block, b int) int {
	n := 0
	for w := 8 * block; w < min(8*block+8, len(p.avail)); w++ {
		n += bits.OnesCount64(p.word(w, b))
	}
	return n
}

func (p *psiSampler) take(prg *psiPRG, one bool) (int, bool) {
	b := 0
	if one {
		b = 1
	}
	if p.left[b] == 0 {
		return 0, false
	}
	k := int(psiBelow(prg, uint64(p.left[b])))
	t := p.tree[b]
	block, step := 0, 1<<bits.Len(uint(len(t)-1))
	for ; step > 0; step >>= 1 {
		if next := block + step; next < len(t) && int(t[next]) <= k {
			block, k = next, k-int(t[next])
		}
	}
	for w := 8 * block; ; w++ {
		x := p.word(w, b)
		if n := bits.OnesCount64(x); k >= n {
			k -= n
			continue
		}
		for ; k > 0; k-- {
			x &= x - 1
		}
		bit := bits.TrailingZeros64(x)
		p.avail[w] &^= 1 << uint(bit)
		for i := block + 1; i < len(t); i += i & -i {
			t[i]--
		}
		p.left[b]--
		return 64*w + bit, true
	}
}

// rest lists the unopened OTs that no position took, in increasing order.
func (p *psiSampler) rest() []uint32 {
	var out []uint32
	for w, x := range p.avail {
		for ; x != 0; x &= x - 1 {
			out = append(out, uint32(64*w+bits.TrailingZeros64(x)))
		}
	}
	return out
}

// psiPrint holds a sender's secret fingerprints: sum of beta^j over the
// unopened OT indices j, and sum of alpha^j u_j over their matrix rows, in
// GF(2^128), against which the indices and rows received again are checked.
type psiPrint struct {
	alpha, beta  psiField
	a, b         psiField
	wantF, wantG psiField
	gotF, gotG   psiField
	count        int
	j            int
	aj, bj       psiField
	ta, tb       [32]psiField
}

func newPSIPrint(prg *psiPRG) *psiPrint {
	p := &psiPrint{a: psiField{Lo: 1}, b: psiField{Lo: 1}}
	for p.alpha == (psiField{}) || p.beta == (psiField{}) {
		p.alpha, p.beta = psiGF(prg.label()), psiGF(prg.label())
	}
	p.ta[0], p.tb[0] = p.alpha, p.beta
	for i := 1; i < 32; i++ {
		p.ta[i], p.tb[i] = psiMul(p.ta[i-1], p.ta[i-1]), psiMul(p.tb[i-1], p.tb[i-1])
	}
	p.restart()
	return p
}

// step returns alpha^j and beta^j for consecutive j = 0, 1, 2, ...
func (p *psiPrint) step() (psiField, psiField) {
	a, b := p.a, p.b
	p.a, p.b = psiMul(p.a, p.alpha), psiMul(p.b, p.beta)
	return a, b
}

// at returns alpha^j and beta^j for increasing j within a chunk.
func (p *psiPrint) at(j int) (psiField, psiField) {
	gap := j - p.j
	for i := 0; gap > 0; i, gap = i+1, gap>>1 {
		if gap&1 == 1 {
			p.aj, p.bj = psiMul(p.aj, p.ta[i]), psiMul(p.bj, p.tb[i])
		}
	}
	p.j = j
	return p.aj, p.bj
}

func (p *psiPrint) restart() { p.j, p.aj, p.bj = 0, psiField{Lo: 1}, psiField{Lo: 1} }
