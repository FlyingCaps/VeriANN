package pir

import (
	"encoding/binary"
	"testing"
)

func TestPIRRoundTrip(t *testing.T) {
	const (
		seed = int64(12345)
		L    = 1
		D    = 10
		S    = 2
	)
	tables, _, _ := BuildTablesFromSeed(seed, L, D, S)
	bpr := S * 4

	for _, pos := range []uint64{0, 17, 511, 1023} {
		keyA, keyB := DPFGen(pos, D)
		evalA := DPFEvalFull8(keyA, D)
		evalB := DPFEvalFull8(keyB, D)

		shA := Aggregate(evalA, &tables[0], D, S)
		shB := Aggregate(evalB, &tables[0], D, S)

		if got := shA.Idx ^ shB.Idx; uint64(got) != pos {
			t.Errorf("pos=%d: idx XOR=%d", pos, got)
		}

		actual := tables[0].DbC[pos*uint64(bpr) : (pos+1)*uint64(bpr)]
		for x := 0; x < bpr; x++ {
			if shA.Ciphertext[x]^shB.Ciphertext[x] != actual[x] {
				t.Fatalf("pos=%d: ciphertext mismatch at byte %d", pos, x)
				break
			}
		}

		for l := 0; l < D; l++ {
			want := (pos>>uint(l))&1 == 1
			if got := shA.Dir[l] != shB.Dir[l]; got != want {
				t.Errorf("pos=%d level=%d: dir XOR=%v want=%v", pos, l, got, want)
			}
		}

		for l := 0; l < D; l++ {
			sib := (pos >> uint(l)) ^ 1
			expectedSh := tables[0].Tree[l][sib*32 : (sib+1)*32]
			for x := 0; x < 32; x++ {
				if shA.Path[l*32+x]^shB.Path[l*32+x] != expectedSh[x] {
					t.Fatalf("pos=%d level=%d byte=%d: path mismatch", pos, l, x)
					break
				}
			}
		}
	}

	t.Run("merkle-self-check", func(t *testing.T) {

		const pos = 7
		bpr := uint64(S * 4)
		leafIn := make([]byte, bpr+4)
		copy(leafIn[:bpr], tables[0].DbC[uint64(pos)*bpr:uint64(pos+1)*bpr])
		binary.LittleEndian.PutUint32(leafIn[bpr:], pos)
		cur := SHA3_256(leafIn)
		idx := uint64(pos)
		for l := 0; l < D; l++ {
			sib := tables[0].Tree[l][(idx^1)*32 : (idx^1+1)*32]
			var concat [64]byte
			if idx&1 == 0 {
				copy(concat[:32], cur[:])
				copy(concat[32:], sib)
			} else {
				copy(concat[:32], sib)
				copy(concat[32:], cur[:])
			}
			cur = SHA3_256(concat[:])
			idx >>= 1
		}
		if cur != tables[0].TableRoot {
			t.Errorf("merkle path doesn't reach root")
		}
	})
}
