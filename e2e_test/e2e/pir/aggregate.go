package pir

import (
	"encoding/binary"
	"math/bits"
)

type AnswerShare struct {
	Ciphertext []byte
	Idx        uint32
	Path       []byte
	Dir        []bool
}

func Aggregate(eval []byte, table *Table, D, S int) *AnswerShare {
	bpr := S * 4
	out := &AnswerShare{
		Ciphertext: make([]byte, bpr),
		Path:       make([]byte, D*32),
		Dir:        make([]bool, D),
	}

	numWords := uint64(1) << (D - 6)
	for w := uint64(0); w < numWords; w++ {
		word := binary.LittleEndian.Uint64(eval[w*8 : w*8+8])
		base := w * 64
		for word != 0 {
			bit := bits.TrailingZeros64(word)
			i := base + uint64(bit)

			row := table.DbC[i*uint64(bpr) : (i+1)*uint64(bpr)]
			for x := 0; x < bpr; x++ {
				out.Ciphertext[x] ^= row[x]
			}
			for l := 0; l < D; l++ {
				sib := (i >> uint(l)) ^ 1
				sh := table.Tree[l][sib*32 : (sib+1)*32]
				for x := 0; x < 32; x++ {
					out.Path[l*32+x] ^= sh[x]
				}
			}
			out.Idx ^= uint32(i)

			word &= word - 1
		}
	}

	for l := 0; l < D; l++ {
		out.Dir[l] = (out.Idx>>uint(l))&1 == 1
	}
	return out
}
