package cross

// Encrypted accumulator tiles are temporary working state, never a recovery
// journal. Only key parts and the retained constant coefficient of c0 are
// stored. Later c0 operations only add accumulators or extract coefficient
// zero; it is never forwarded or multiplied again. No key, decoded row or
// release share is written.
import (
	"bufio"
	"encoding/binary"
	"errors"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"io"
	"os"
)

type chainSpool struct {
	path     string
	level    int
	metadata [][][]rlwe.MetaData
}

func (b *ChainTotals) SetSpool(path string) { b.spool = &chainSpool{path: path} }
func (b *ChainTotals) ClearSpool() {
	if b.spool != nil {
		os.Remove(b.spool.path)
		b.spool = nil
	}
}
func (b *ChainTotals) saveSpool() (err error) {
	s := b.spool
	if s == nil || b.main == nil {
		return errors.New("Missing row accumulator")
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("Cannot store encrypted row accumulator")
	}
	defer f.Close()
	w := bufio.NewWriterSize(f, 1<<20)
	s.level = b.main[0][0].Level()
	s.metadata = make([][][]rlwe.MetaData, 2)
	low, err := levelProfile(b.profile, s.level)
	if err != nil {
		return err
	}
	for check, acc := range [][][]*rlwe.Ciphertext{b.main, b.check} {
		s.metadata[check] = make([][]rlwe.MetaData, len(acc))
		for lane, cts := range acc {
			par := low.Params[lane]
			rq := par.RingQ()
			s.metadata[check][lane] = make([]rlwe.MetaData, len(cts))
			for out, ct := range cts {
				s.metadata[check][lane][out] = *ct.MetaData
				rq.INTT(ct.Value[0], ct.Value[0])
				for _, q := range ct.Value[0].Coeffs {
					if err = binary.Write(w, binary.LittleEndian, q[0]); err != nil {
						return err
					}
				}
				for _, part := range ct.Value[1:] {
					if _, err = w.Write(pack(par, part)); err != nil {
						return err
					}
				}
			}
		}
	}
	if err = w.Flush(); err != nil {
		return err
	}
	b.main = nil
	b.check = nil
	return nil
}
func (b *ChainTotals) loadSpool() error {
	s := b.spool
	if s == nil || len(s.metadata) == 0 || b.main != nil {
		return nil
	}
	f, err := os.Open(s.path)
	if err != nil {
		return errors.New("Encrypted row accumulator was lost")
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 1<<20)
	low, err := levelProfile(b.profile, s.level)
	if err != nil {
		return err
	}
	all := make([][][]*rlwe.Ciphertext, 2)
	for check := range all {
		all[check] = make([][]*rlwe.Ciphertext, len(low.Params))
		for lane, par := range low.Params {
			size := 0
			for _, q := range par.Q() {
				for q > 0 {
					size += par.N() / 8
					q >>= 1
				}
			}
			data := make([]byte, size)
			all[check][lane] = make([]*rlwe.Ciphertext, len(s.metadata[check][lane]))
			for out, meta := range s.metadata[check][lane] {
				ct := bgv.NewCiphertext(par, len(b.names), s.level)
				*ct.MetaData = meta
				for _, q := range ct.Value[0].Coeffs {
					if err = binary.Read(r, binary.LittleEndian, &q[0]); err != nil {
						return errors.New("Incomplete encrypted row accumulator")
					}
				}
				par.RingQ().NTT(ct.Value[0], ct.Value[0])
				for part := 1; part < len(ct.Value); part++ {
					if _, err = io.ReadFull(r, data); err != nil {
						return errors.New("Incomplete encrypted row accumulator")
					}
					ct.Value[part], err = unpack(par, data)
					if err != nil {
						return err
					}
				}
				all[check][lane][out] = ct
			}
		}
	}
	if _, err = r.ReadByte(); err != io.EOF {
		return errors.New("Unexpected encrypted row accumulator suffix")
	}
	b.main = all[0]
	b.check = all[1]
	return nil
}
