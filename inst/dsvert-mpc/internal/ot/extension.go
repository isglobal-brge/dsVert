// Package ot contains the existing IKNP/KOS kernels. Labels are 128-bit OT
// seeds, not prime-field elements. Transcripts and hash choices are unchanged.
package ot

import (
	"crypto/aes"
	"crypto/cipher"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"github.com/markkurossi/mpc/ot"
)

const (
	iknpK             = 128
	iknpChunkSize     = 8 * 1024
	iknpChunkByteRows = iknpChunkSize / iknpK
	iknpChunkRows     = iknpChunkByteRows * 8
)

func iknpRandomBaseWires() ([]ot.Wire, error) {
	wires := make([]ot.Wire, iknpK)
	for i := range wires {
		l0, err := ot.NewLabel(crand.Reader)
		if err != nil {
			return nil, err
		}
		l1, err := ot.NewLabel(crand.Reader)
		if err != nil {
			return nil, err
		}
		wires[i] = ot.Wire{L0: l0, L1: l1}
	}
	return wires, nil
}

func iknpReceiverExtend(wires []ot.Wire, choices []bool, domain string) ([]ot.Label, []byte, error) {
	var g0 [iknpK]cipher.Stream
	var g1 [iknpK]cipher.Stream
	var err error
	for i := 0; i < iknpK; i++ {
		g0[i], err = iknpNewPrg(iknpDeriveSeed(wires[i].L0, domain))
		if err != nil {
			return nil, nil, err
		}
		g1[i], err = iknpNewPrg(iknpDeriveSeed(wires[i].L1, domain))
		if err != nil {
			return nil, nil, err
		}
	}

	labels := make([]ot.Label, len(choices))
	uMatrix := make([]byte, 0, ((len(choices)+7)/8)*iknpK)
	var chunk [iknpChunkSize]byte
	var tmp [iknpChunkByteRows]byte

	for ofs := 0; ofs < len(choices); {
		rows := iknpChunkRows
		if rows > len(choices)-ofs {
			rows = len(choices) - ofs
		}
		byteRows := (rows + 7) / 8
		choiceBytes := iknpPackChoiceChunk(choices[ofs:ofs+rows], byteRows)

		for i := 0; i < iknpK; i++ {
			col := chunk[i*byteRows : (i+1)*byteRows]
			iknpPrg(g0[i], col)
			iknpPrg(g1[i], tmp[:byteRows])
			iknpXor(tmp[:byteRows], col)
			iknpXor(tmp[:byteRows], choiceBytes)
			uMatrix = append(uMatrix, tmp[:byteRows]...)
		}
		iknpCreateLabels(labels[ofs:], chunk[:], byteRows)
		ofs += rows
	}
	return labels, uMatrix, nil
}

func iknpSenderLabels(baseLabels []ot.Label, increment ot.Label, uMatrix []byte, n int, domain string) ([]ot.Label, error) {
	var g0 [iknpK]cipher.Stream
	var err error
	for i := 0; i < iknpK; i++ {
		g0[i], err = iknpNewPrg(iknpDeriveSeed(baseLabels[i], domain))
		if err != nil {
			return nil, err
		}
	}
	labels := make([]ot.Label, n)
	var t [iknpChunkSize]byte
	pos := 0
	for ofs := 0; ofs < n; {
		rows := iknpChunkRows
		if rows > n-ofs {
			rows = n - ofs
		}
		byteRows := (rows + 7) / 8
		chunkLen := byteRows * iknpK
		if pos+chunkLen > len(uMatrix) {
			return nil, fmt.Errorf("u_matrix too short")
		}
		uChunk := uMatrix[pos : pos+chunkLen]
		for i := 0; i < iknpK; i++ {
			col := t[i*byteRows : (i+1)*byteRows]
			iknpPrg(g0[i], col)
			if increment.Bit(i) == 1 {
				iknpXor(col, uChunk[i*byteRows:(i+1)*byteRows])
			}
		}
		iknpCreateLabels(labels[ofs:], t[:], byteRows)
		ofs += rows
		pos += chunkLen
	}
	if pos != len(uMatrix) {
		return nil, fmt.Errorf("u_matrix trailing bytes: got %d want %d", len(uMatrix), pos)
	}
	return labels, nil
}

func iknpPad(label ot.Label, index int, branch byte) ot.Label {
	const prefix = "dsvert-iknp-v1"
	var data ot.LabelData
	var input [len(prefix) + 16 + 8 + 1]byte
	copy(input[:len(prefix)], prefix)
	copy(input[len(prefix):len(prefix)+16], label.Bytes(&data))
	binary.LittleEndian.PutUint64(input[len(prefix)+16:len(prefix)+24], uint64(index))
	input[len(input)-1] = branch
	sum := sha256.Sum256(input[:])
	var out ot.Label
	out.SetBytes(sum[:16])
	return out
}

func iknpDeriveSeed(label ot.Label, domain string) ot.Label {
	var data ot.LabelData
	h := sha256.New()
	h.Write([]byte("dsvert-iknp-seed-v1"))
	h.Write(label.Bytes(&data))
	h.Write([]byte(domain))
	sum := h.Sum(nil)
	var out ot.Label
	out.SetBytes(sum[:16])
	return out
}

func iknpNewPrg(key ot.Label) (cipher.Stream, error) {
	var data ot.LabelData
	block, err := aes.NewCipher(key.Bytes(&data))
	if err != nil {
		return nil, err
	}
	var iv [16]byte
	return cipher.NewCTR(block, iv[:]), nil
}

func iknpPrg(c cipher.Stream, buf []byte) {
	clear(buf)
	c.XORKeyStream(buf, buf)
}

func iknpXor(dst, src []byte) {
	for i := range dst {
		dst[i] ^= src[i]
	}
}

func iknpPackChoiceChunk(bits []bool, byteRows int) []byte {
	out := make([]byte, byteRows)
	for i, b := range bits {
		if b {
			out[i/8] |= 1 << uint(i%8)
		}
	}
	return out
}

// Transpose 8x8 bit tiles with fixed word shuffles. The byte and bit order
// is identical to the former bit-at-a-time loop, including partial final rows.
func iknpCreateLabels(labels []ot.Label, buf []byte, w int) {
	end := min(w*8, len(labels))
	clear(labels[:end])
	for row := 0; row < w; row++ {
		for col := 0; col < iknpK; col += 8 {
			var x uint64
			for j := 0; j < 8; j++ {
				x |= uint64(buf[(col+j)*w+row]) << uint(8*j)
			}
			t := (x ^ (x >> 7)) & 0x00aa00aa00aa00aa
			x ^= t ^ (t << 7)
			t = (x ^ (x >> 14)) & 0x0000cccc0000cccc
			x ^= t ^ (t << 14)
			t = (x ^ (x >> 28)) & 0x00000000f0f0f0f0
			x ^= t ^ (t << 28)
			for bit := 0; bit < 8 && row*8+bit < end; bit++ {
				v := ((x >> uint(8*bit)) & 255) << uint(col&63)
				if col < 64 {
					labels[row*8+bit].D0 |= v
				} else {
					labels[row*8+bit].D1 |= v
				}
			}
		}
	}
}
