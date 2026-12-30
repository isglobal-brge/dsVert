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

	"github.com/markkurossi/mpc/ot"
)

// The leader's live state must stay below psiMemory, and while matching the
// worker's Go heap is held below psiHeapLimit (never above a stricter limit
// set for the process), so that a server with 2 GB keeps room for R.
const (
	psiPermTile   = 1 << 18
	psiFilterTile = 1 << 16
	psiMemory     = 1280 << 20
	psiHeapLimit  = 1536 << 20
)

// Test hooks: every authenticated plaintext an owner receives, and a leader's
// complete filter GBF* with its own index sets just before its output.
var psiObserve func(owner, from int, step string, plain []byte)
var psiObserveOutput func(owner int, filter []ot.Label, own psiItems)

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
	own       psiItems
	bf        psiBits
	acc       []ot.Label
	execs     []*psiExec
	mine      map[int][]byte
	theirs    map[int][]byte
	online    bool
	filters   map[int]int
	sent      bool
}

type psiExec struct {
	name     string
	peer     int
	receiver bool
	tiles    int
	// receiver
	rb      *psiBaseReceiver
	choice  psiBits
	padding []psiBits
	opened  []uint32
	cont    bool
	// sender
	sb      *psiBaseSender
	inC     psiBits
	m0      []ot.Label
	m1      []ot.Label
	got     int
	checked bool
	used    psiBits
	filled  int
	// both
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

// psiMemoryNeed is the largest matching state of any owner: the leader's
// (m - 1) sender strings, its filter, one permutation with its inverse and
// candidate lists at a time, its own index sets.
func psiMemoryNeed(p psiParams, owners int) int {
	return (owners-1)*p.NOT*16 + p.NBF*20 + p.NOT*8 + p.N*p.K*4 + p.NOT/4
}

// The digest that every owner commits to with its coin: the roster, the
// declared sizes and the parameters taken from the largest.
func (s *psiSession) agreement() []byte {
	sizes := make([]int, len(s.keys))
	for i := range sizes {
		sizes[i] = s.sizes[i]
	}
	d := sha256.Sum256(append([]byte("dsVert PSImple agreement v1\x00"), canonical(struct {
		Context []byte
		Keys    []string
		Sizes   []int
		Params  psiParams
	}{s.f.context, s.keys, sizes, s.par})...))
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
			e := &psiExec{name: strconv.Itoa(other) + role, peer: j}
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
	out := make([]bool, rows+psiKOSPadding)
	for i := 0; i < rows; i++ {
		out[i] = e.choice.get(t*psiTileRows + i)
	}
	for i := 0; i < psiKOSPadding; i++ {
		out[rows+i] = e.padding[t].get(i)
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
	e.padding = make([]psiBits, s.tileCount())
	for t := range e.padding {
		e.padding[t] = newPSIBits(psiKOSPadding)
		for i := 0; i < psiKOSPadding; i++ {
			if prg.label().D0&1 == 1 {
				e.padding[t].set(i)
			}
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
// incident with the sender.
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
				return psiPlain{fmt.Errorf("Matching %d people across %d owners needs about %.1f GB on the leading server, above its %.1f GB budget", largest, len(s.keys), float64(need)/1e9, float64(psiMemory)/1e9)}
			}
			s.par = p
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
	run.own = newPSIItems(*run.hash, s.items)
	bf, err := psiBloom(*run.hash, run.own, s.par.N)
	if err != nil {
		return err
	}
	run.bf = bf
	return s.offline(run)
}

// Figure 4, step 1, sender: base OT choices and its secret challenge set C.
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
	e.m1 = make([]ot.Label, s.par.NOT)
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
		_, u, err := psiExtendTile(e.rb, s.tileChoices(e, t), s.domain(run, e, t))
		if err != nil {
			return nil, false, err
		}
		e.tiles++
		return u, e.tiles < s.tileCount(), nil
	})
	return nil
}

// Extension tiles at the sender: KOS check, then the random strings.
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
	for i, label := range q {
		j := t*psiTileRows + i
		if e.inC.get(j) {
			e.m0 = append(e.m0, psiSenderZero(label, j))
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
		s.send(e.peer, s.step(run.r, e.name+"/challenge"), out)
	}
	return nil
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
		labels, err := psiTileLabels(e.rb, s.tileChoices(e, t), s.domain(run, e, t))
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

func (s *psiSession) accumulator(run *psiRun) []ot.Label {
	if run.acc == nil {
		run.acc = make([]ot.Label, s.par.NBF)
	}
	return run.acc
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

// advance starts the online phase and finishes what can be finished.
func (s *psiSession) advance(run *psiRun) error {
	if !run.online && s.offlineDone(run) {
		run.online = true
		s.accumulator(run)
		for _, e := range run.execs {
			if e.receiver {
				s.permuteStream(run, e)
			}
		}
	}
	if !run.online {
		return nil
	}
	for _, e := range run.execs {
		if !e.done {
			return nil
		}
	}
	if s.me != run.leader {
		if run.sent || len(run.theirs) != len(s.keys)-2 {
			return nil
		}
		// Steps 6 and 7: re-randomise over the owner's own items, add the zero
		// shares and send the result to the leader, tile by tile.
		if err := psiReRandomise(run.acc, run.own); err != nil {
			return psiPlain{err}
		}
		run.sent = true
		pos := 0
		s.stream(run.leader, s.step(run.r, "filter"), func() ([]byte, bool, error) {
			end := min(pos+psiFilterTile, s.par.NBF)
			tile := append([]ot.Label(nil), run.acc[pos:end]...)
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
			if pos == s.par.NBF {
				run.acc = nil
			}
			return out, pos < s.par.NBF, nil
		})
		return nil
	}
	for _, j := range s.others() {
		if run.filters[j] != s.par.NBF {
			return nil
		}
	}
	// Steps 8 and 9: an own item whose codeword in GBF* is zero is held by all.
	if psiObserveOutput != nil {
		psiObserveOutput(s.me, run.acc, run.own)
	}
	for i := 0; i < run.own.len(); i++ {
		y := psiCodeword(run.acc, run.own.of(i))
		if y.D0 == 0 && y.D1 == 0 {
			s.common = append(s.common, i)
		}
	}
	run.acc = nil
	run.sent = true
	for _, j := range s.others() {
		s.send(j, s.step(run.r, "done"), []byte{})
	}
	s.cur = nil
	debug.FreeOSMemory()
	return s.startRun(run.r + 1)
}

// Figure 4, step 4, receiver: a random injection of the filter's positions into
// the unopened OTs with B[i] = c_pi(i), sent in tiles; its own strings go into
// the accumulator.
// The permutation is computed when the client first asks for it, so that a
// leader holds one permutation at a time.
func (s *psiSession) permuteStream(run *psiRun, e *psiExec) {
	w := s.width()
	pos := 0
	var pi []uint32
	s.stream(e.peer, s.step(run.r, e.name+"/perm"), func() ([]byte, bool, error) {
		if pi == nil {
			var err error
			if pi, err = s.permute(run, e); err != nil {
				return nil, false, err
			}
		}
		end := min(pos+psiPermTile, s.par.NBF)
		out := make([]byte, ((end-pos)*w+7)/8)
		for r := pos; r < end; r++ {
			psiPut(out, (r-pos)*w, w, uint64(pi[r]))
		}
		pos = end
		if pos == s.par.NBF {
			pi = []uint32{}
		}
		return out, pos < s.par.NBF, nil
	})
}

func (s *psiSession) permute(run *psiRun, e *psiExec) ([]uint32, error) {
	prg, err := newPSIPRG()
	if err != nil {
		return nil, err
	}
	open := newPSIBits(s.par.NOT)
	for _, j := range e.opened {
		open.set(int(j))
	}
	var ones, zeros []uint32
	for j := 0; j < s.par.NOT; j++ {
		if open.get(j) {
			continue
		}
		if e.choice.get(j) {
			ones = append(ones, uint32(j))
		} else {
			zeros = append(zeros, uint32(j))
		}
	}
	for _, list := range [][]uint32{ones, zeros} {
		for i := len(list) - 1; i > 0; i-- {
			k := psiBelow(prg, uint64(i+1))
			list[i], list[k] = list[k], list[i]
		}
	}
	pi := make([]uint32, s.par.NBF)
	inv := make([]uint32, s.par.NOT)
	for r := 0; r < s.par.NBF; r++ {
		var j uint32
		if run.bf.get(r) {
			if len(ones) == 0 {
				return nil, psiPlain{errors.New("Too few random OTs with choice one for this filter; match people again")}
			}
			j, ones = ones[0], ones[1:]
		} else {
			if len(zeros) == 0 {
				return nil, psiPlain{errors.New("Too few random OTs with choice zero for this filter; match people again")}
			}
			j, zeros = zeros[0], zeros[1:]
		}
		pi[r] = j
		inv[j] = uint32(r) + 1
	}
	acc := s.accumulator(run)
	for t := 0; t < s.tileCount(); t++ {
		labels, err := psiTileLabels(e.rb, s.tileChoices(e, t), s.domain(run, e, t))
		if err != nil {
			return nil, err
		}
		for i, label := range labels {
			j := t*psiTileRows + i
			if r := inv[j]; r != 0 {
				acc[r-1].Xor(psiReceiverString(label, j, e.choice.get(j)))
			}
		}
	}
	e.done = true
	e.rb, e.choice, e.padding = nil, nil, nil
	return pi, nil
}

// The sender's strings at the permuted positions go into its accumulator.
func (s *psiSession) onPerm(run *psiRun, e *psiExec, plain []byte) error {
	if !e.checked || e.done {
		return errors.New("Unexpected permutation")
	}
	w := s.width()
	count := min(psiPermTile, s.par.NBF-e.filled)
	if len(plain) != (count*w+7)/8 || (count*w)&7 != 0 && plain[len(plain)-1]>>uint((count*w)&7) != 0 {
		return errors.New("Invalid permutation tile")
	}
	if e.used == nil {
		e.used = newPSIBits(s.par.NOT)
	}
	acc := s.accumulator(run)
	for i := 0; i < count; i++ {
		j := int(psiGet(plain, i*w, w))
		if j >= s.par.NOT || e.inC.get(j) || e.used.get(j) {
			return errors.New("The permutation is not an injection into the unopened OTs")
		}
		e.used.set(j)
		acc[e.filled+i].Xor(e.m1[j])
	}
	e.filled += count
	if e.filled == s.par.NBF {
		e.done = true
		e.m1, e.used, e.inC = nil, nil, nil
		return s.advance(run)
	}
	return nil
}

func (s *psiSession) onFilter(run *psiRun, from int, plain []byte) error {
	if s.me != run.leader {
		return errors.New("Unexpected garbled filter")
	}
	pos := run.filters[from]
	count := min(psiFilterTile, s.par.NBF-pos)
	if count <= 0 || len(plain) != 16*count {
		return errors.New("Invalid garbled filter tile")
	}
	acc := s.accumulator(run)
	for i := 0; i < count; i++ {
		var l ot.Label
		l.SetBytes(plain[16*i:])
		acc[pos+i].Xor(l)
	}
	run.filters[from] = pos + count
	return s.advance(run)
}

// pull returns sealed packets up to about budget bytes, producing tiles on
// demand.
func (s *psiSession) pull(budget int) ([]string, []string, error) {
	var to, out []string
	size := 0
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
	// A permutation computed above may complete this owner's part of the run.
	if s.cur != nil {
		if err := s.advance(s.cur); err != nil {
			return nil, nil, err
		}
	}
	return to, out, nil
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
	return s.pull(budget)
}

func (e psiPlain) Unwrap() error { return e.error }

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
