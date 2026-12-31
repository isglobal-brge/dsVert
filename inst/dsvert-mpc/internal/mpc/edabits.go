package mpc

import (
	"errors"
	"fmt"
	"math/big"
	"math/bits"
)

type edaBit struct {
	a value
	b []binaryValue
}

func clearEdaBits(v []edaBit) {
	for _, x := range v {
		wipe(x.a.x)
		wipe(x.a.mac)
		clear(x.b)
	}
	clear(v)
}

// NewMASCOTEdaBits selects the published mixed-domain preprocessing for the
// synthetic engine. There is still no registered production entry endpoint.
func NewMASCOTEdaBits(transport PeerTransport, journal Journal) *mascot {
	m := NewMASCOT(transport, journal)
	m.eda = true
	m.edaPool = map[uint][]edaBit{}
	return m
}

// addBits is the ripple circuit of Escudero et al. equation (1), with exactly
// one AND per position. Private checking supplies its specified unchecked
// private triples; global addition uses checked Tinier triples.
func (t *tiny) addBits(a, b [][]binaryValue, width int, triples [][3]binaryValue) ([][]binaryValue, error) {
	if len(a) == 0 || len(a) != len(b) || len(triples) != 0 && len(triples) != len(a)*width {
		return nil, ErrPreprocessing
	}
	carry := make([]binaryValue, len(a))
	out := make([][]binaryValue, len(a))
	for i := range out {
		out[i] = make([]binaryValue, width+1)
	}
	for bit := 0; bit < width; bit++ {
		left, right := make([]binaryValue, len(a)), make([]binaryValue, len(a))
		for i := range a {
			x, y := t.public(0), t.public(0)
			if bit < len(a[i]) {
				x = a[i][bit]
			}
			if bit < len(b[i]) {
				y = b[i][bit]
			}
			out[i][bit] = binaryXOR(binaryXOR(x, y), carry[i])
			left[i] = binaryXOR(x, carry[i])
			right[i] = binaryXOR(y, carry[i])
		}
		var product []binaryValue
		var err error
		if len(triples) == 0 {
			product, err = t.and(left, right)
		} else {
			chosen := make([][3]binaryValue, len(a))
			for i := range chosen {
				chosen[i] = triples[i*width+bit]
				triples[i*width+bit] = [3]binaryValue{}
			}
			product, err = t.beaver(left, right, chosen)
			clear(chosen)
		}
		clear(left)
		clear(right)
		if err != nil {
			return nil, err
		}
		for i := range carry {
			carry[i] = binaryXOR(carry[i], product[i])
		}
		clear(product)
	}
	for i := range out {
		out[i][width] = carry[i]
	}
	clear(carry)
	return out, nil
}
func (t *tiny) beaver(a, b []binaryValue, triples [][3]binaryValue) ([]binaryValue, error) {
	if len(a) != len(b) || len(a) != len(triples) || len(a) == 0 {
		return nil, ErrPreprocessing
	}
	diff := make([]binaryValue, 0, 2*len(a))
	for i, v := range triples {
		diff = append(diff, binaryXOR(a[i], v[0]), binaryXOR(b[i], v[1]))
	}
	de, err := t.open(diff)
	clear(diff)
	if err != nil {
		return nil, err
	}
	out := make([]binaryValue, len(a))
	for i, v := range triples {
		d, e := de[2*i], de[2*i+1]
		out[i] = binaryXOR(v[2], binaryXOR(binaryScale(v[1], d), binaryXOR(binaryScale(v[0], e), t.public(d&e))))
	}
	clear(de)
	return out, nil
}

// A literal Table 1 profile: s=40, B=C=C'=5 and N=1024. Smaller batches
// are not substituted into this table. Unused outputs remain session-local.
const edaCount, edaBucket = 1024, 5

func (m *mascot) privateEdaBits(source, id string, width uint, masks []daBit) ([]edaBit, error) {
	const candidates = edaCount*edaBucket + edaBucket
	ntriples := (edaCount*(edaBucket-1) + edaBucket) * int(width)
	s, t := m.s, m.binary
	own := make([]byte, candidates*int(width)+3*ntriples)
	var input []*big.Int
	if source == s.owner {
		random, err := randomBinary(len(own))
		if err != nil {
			return nil, err
		}
		copy(own, random)
		clear(random)
		input = make([]*big.Int, candidates)
		for i := range input {
			input[i] = new(big.Int)
			for j := uint(0); j < width; j++ {
				input[i].SetBit(input[i], int(j), uint(own[i*int(width)+int(j)]))
			}
		}
		for i := 0; i < ntriples; i++ {
			p := candidates*int(width) + 3*i
			own[p+2] = own[p] & own[p+1]
		}
	}
	defer clear(own)
	defer func() {
		for _, v := range input {
			wipe(v)
		}
	}()
	// Authenticate in bounded tiles; the proposing party knows these private
	// values, as required by Figures 4 and 5.
	shared := make([]binaryValue, len(own))
	tile := int(max(uint64(1), s.plan.MemoryBytes/uint64(2048*len(s.plan.Owners))))
	for first := 0; first < len(own); {
		n := min(tile, len(own)-first)
		v, err := t.authenticate(own[first : first+n])
		if err != nil {
			return nil, err
		}
		copy(shared[first:], v)
		clear(v)
		first += n
	}
	defer clear(shared)
	av := make([]value, candidates)
	tile = int(max(uint64(1), s.plan.MemoryBytes/(uint64(s.field.prime.BitLen())*uint64(512+64*len(s.plan.Owners))*4)))
	for first := 0; first < candidates; {
		n := min(tile, candidates-first)
		var local []*big.Int
		if source == s.owner {
			local = input[first : first+n]
		}
		v, err := m.authenticate(source, local, n)
		if err != nil {
			return nil, err
		}
		copy(av[first:], v)
		first += n
	}
	defer clearValues(av)
	ep, err := t.permute(candidates)
	if err != nil {
		return nil, err
	}
	tp, err := t.permute(ntriples)
	if err != nil {
		return nil, err
	}
	getTriple := func(j int) [3]binaryValue {
		p := candidates*int(width) + 3*j
		return [3]binaryValue{shared[p], shared[p+1], shared[p+2]}
	}
	ea := make([]value, edaBucket)
	eb := make([]binaryValue, 0, edaBucket*int(width)+3*edaBucket*int(width))
	for i, j := range ep[:edaBucket] {
		ea[i] = av[j]
		eb = append(eb, shared[j*int(width):(j+1)*int(width)]...)
	}
	for _, j := range tp[:edaBucket*int(width)] {
		v := getTriple(j)
		eb = append(eb, v[:]...)
	}
	ac, err := s.open(id+"/opened-eda", ea)
	clear(ea)
	if err != nil {
		return nil, err
	}
	bc, err := t.open(eb)
	clear(eb)
	if err != nil {
		return nil, err
	}
	for i := 0; i < edaBucket; i++ {
		v := new(big.Int)
		for j := uint(0); j < width; j++ {
			v.SetBit(v, int(j), uint(bc[i*int(width)+int(j)]))
		}
		if v.Cmp(ac[i]) != 0 {
			return nil, s.fail(errors.New("opened edaBit differs"))
		}
	}
	for i := edaBucket * int(width); i < len(bc); i += 3 {
		if bc[i]&bc[i+1] != bc[i+2] {
			return nil, s.fail(errors.New("opened private triple differs"))
		}
	}
	clear(bc)
	ep = ep[edaBucket:]
	tp = tp[edaBucket*int(width):]
	left, right := make([][]binaryValue, edaCount*(edaBucket-1)), make([][]binaryValue, edaCount*(edaBucket-1))
	sums := make([]value, len(left))
	triples := make([][3]binaryValue, len(tp))
	for i, j := range tp {
		triples[i] = getTriple(j)
	}
	for i := 0; i < edaCount; i++ {
		head := ep[i*edaBucket]
		for j := 1; j < edaBucket; j++ {
			pos := i*(edaBucket-1) + j - 1
			other := ep[i*edaBucket+j]
			left[pos] = shared[head*int(width) : (head+1)*int(width)]
			right[pos] = shared[other*int(width) : (other+1)*int(width)]
			sums[pos] = s.plus(av[head], av[other])
		}
	}
	added, err := t.addBits(left, right, int(width), triples)
	clear(triples)
	if err != nil {
		return nil, err
	}
	carry := make([]binaryValue, len(added))
	for i := range carry {
		carry[i] = added[i][width]
	}
	ca, err := t.toArithmetic(carry, masks)
	clear(carry)
	if err != nil {
		return nil, err
	}
	for i := range sums {
		sums[i] = s.minus(sums[i], s.times(ca[i], pow2(width)))
	}
	clearValues(ca)
	ac, err = s.open(id+"/bucket-sums", sums)
	clearValues(sums)
	if err != nil {
		return nil, err
	}
	eb = make([]binaryValue, 0, len(added)*int(width))
	for _, v := range added {
		eb = append(eb, v[:width]...)
		clear(v)
	}
	bc, err = t.open(eb)
	clear(eb)
	if err != nil {
		return nil, err
	}
	for i, v := range ac {
		want := new(big.Int)
		for j := uint(0); j < width; j++ {
			want.SetBit(want, int(j), uint(bc[i*int(width)+int(j)]))
		}
		if v.Cmp(want) != 0 {
			return nil, s.fail(errors.New("private edaBit bucket differs"))
		}
	}
	clear(bc)
	if err = m.check(); err != nil {
		return nil, err
	}
	out := make([]edaBit, edaCount)
	for i := range out {
		j := ep[i*edaBucket]
		out[i] = edaBit{value{new(big.Int).Set(av[j].x), new(big.Int).Set(av[j].mac)}, append([]binaryValue(nil), shared[j*int(width):(j+1)*int(width)]...)}
	}
	return out, nil
}

func (m *mascot) generateEdaBits(width uint) ([]edaBit, error) {
	if width == 0 || width >= uint(m.s.field.prime.BitLen()) || m.s.plan.CheckBits != 40 {
		return nil, ErrPreprocessing
	}
	// Covers private edaBits, private triples, binary opens, conversion queues,
	// and overlapping wire encodings. Pool reservations are charged separately.
	working := uint64(edaCount) * uint64(width) * uint64(1024+256*len(m.s.plan.Owners))
	if working+m.edaBytes > m.s.plan.MemoryBytes {
		return nil, errors.New("edaBit batch exceeds its working budget")
	}
	m.edaSerial++
	id := fmt.Sprintf("eda/%d/%d", width, m.edaSerial)
	high := bits.Len(uint(len(m.s.plan.Owners) - 1))
	needed := edaCount * ((edaBucket-1)*len(m.s.plan.Owners) + high)
	extra := 0
	if len(m.daPool) == 0 {
		extra = daBitBatch
	}
	masks, err := m.checkedDaBits(id, needed+extra)
	if err != nil {
		return nil, err
	}
	defer clearDaBits(masks)
	if extra > 0 {
		m.daPool = append(m.daPool, masks[needed:]...)
		clear(masks[needed:])
		masks = masks[:needed]
	}
	return m.combineEdaBits(width, id, masks)
}

// Internal implementation shared with the explicit test-dealer fixture.
// Production callers obtain masks exclusively from checkedDaBits above.
func (m *mascot) combineEdaBits(width uint, id string, masks []daBit) ([]edaBit, error) {
	high := bits.Len(uint(len(m.s.plan.Owners) - 1))
	needed := edaCount * ((edaBucket-1)*len(m.s.plan.Owners) + high)
	if len(masks) != needed {
		return nil, ErrPreprocessing
	}
	var err error
	if err = m.begin(id, 1); err != nil {
		return nil, err
	}
	t, err := m.binaryBackend()
	if err != nil {
		return nil, err
	}
	var total []edaBit
	defer func() { clearEdaBits(total) }()
	for owner, source := range m.s.plan.Owners {
		start := owner * edaCount * (edaBucket - 1)
		part, err := m.privateEdaBits(source, id+"/"+source, width, masks[start:start+edaCount*(edaBucket-1)])
		if err != nil {
			return nil, err
		}
		if total == nil {
			total = part
			continue
		}
		a, b := make([][]binaryValue, edaCount), make([][]binaryValue, edaCount)
		for i := range a {
			a[i] = total[i].b
			b[i] = part[i].b
		}
		added, err := t.addBits(a, b, int(width)+high, nil)
		if err != nil {
			return nil, err
		}
		for i := range total {
			sum := m.s.plus(total[i].a, part[i].a)
			wipe(total[i].a.x)
			wipe(total[i].a.mac)
			clear(total[i].b)
			total[i] = edaBit{sum, added[i][:int(width)+high]}
		}
		clearEdaBits(part)
	}
	carry := make([]binaryValue, edaCount*high)
	for i, v := range total {
		copy(carry[i*high:], v.b[width:])
	}
	start := len(m.s.plan.Owners) * edaCount * (edaBucket - 1)
	ca, err := t.toArithmetic(carry, masks[start:])
	clear(carry)
	if err != nil {
		return nil, err
	}
	for i := range total {
		for j := 0; j < high; j++ {
			v := m.s.minus(total[i].a, m.s.times(ca[i*high+j], pow2(width+uint(j))))
			wipe(total[i].a.x)
			wipe(total[i].a.mac)
			total[i].a = v
		}
		clear(total[i].b[width:])
		total[i].b = total[i].b[:width:width]
	}
	clearValues(ca)
	if err = m.end(); err != nil {
		return nil, err
	}
	out := total
	total = nil
	return out, nil
}
func (m *mascot) takeEdaBit(width uint) (edaBit, error) {
	if len(m.edaPool[width]) == 0 {
		batch, err := m.generateEdaBits(width)
		if err != nil {
			return edaBit{}, err
		}
		m.edaPool[width] = batch
		m.edaBytes += uint64(len(batch)) * (uint64(width)*32 + 512)
	}
	v := m.edaPool[width][0]
	m.edaPool[width][0] = edaBit{}
	m.edaPool[width] = m.edaPool[width][1:]
	m.edaBytes -= uint64(width)*32 + 512
	return v, nil
}
func (m *mascot) integerEdaMask(k, lowWidth uint) (value, value, []binaryValue, error) {
	low, err := m.takeEdaBit(lowWidth)
	if err != nil {
		return value{}, value{}, nil, err
	}
	high, err := m.takeEdaBit(k + m.s.plan.MaskBits - lowWidth)
	if err != nil {
		clearEdaBits([]edaBit{low})
		return value{}, value{}, nil, err
	}
	mask := m.s.plus(low.a, m.s.times(high.a, pow2(lowWidth)))
	clearEdaBits([]edaBit{high})
	return mask, low.a, low.b, nil
}
