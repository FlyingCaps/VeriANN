package pir

import (
	"encoding/binary"
	"math/rand"
)

type Table struct {
	K         [16]byte
	DbC       []byte
	Tree      [][]byte
	TableRoot [32]byte
}

func BuildTablesFromSeed(seed int64, L, D, S int) (
	tables []Table, stateActual [16]byte, globalRoot [32]byte) {

	rng := rand.New(rand.NewSource(seed))
	bpr := S * 4
	N := uint64(1) << D

	tables = make([]Table, L)

	for t := 0; t < L; t++ {
		rng.Read(tables[t].K[:])
	}
	rng.Read(stateActual[:])

	for t := 0; t < L; t++ {
		tables[t].DbC = make([]byte, N*uint64(bpr))
		rng.Read(tables[t].DbC)

		tables[t].Tree = make([][]byte, D+1)

		tables[t].Tree[0] = make([]byte, N*32)
		leafIn := make([]byte, bpr+4)
		for i := uint64(0); i < N; i++ {
			copy(leafIn[:bpr], tables[t].DbC[i*uint64(bpr):(i+1)*uint64(bpr)])
			binary.LittleEndian.PutUint32(leafIn[bpr:], uint32(i))
			h := SHA3_256(leafIn)
			copy(tables[t].Tree[0][i*32:(i+1)*32], h[:])
		}

		for l := 1; l <= D; l++ {
			nl := N >> l
			tables[t].Tree[l] = make([]byte, nl*32)
			concat := make([]byte, 64)
			for j := uint64(0); j < nl; j++ {
				copy(concat[:32], tables[t].Tree[l-1][2*j*32:(2*j+1)*32])
				copy(concat[32:], tables[t].Tree[l-1][(2*j+1)*32:(2*j+2)*32])
				h := SHA3_256(concat)
				copy(tables[t].Tree[l][j*32:(j+1)*32], h[:])
			}
		}
		copy(tables[t].TableRoot[:], tables[t].Tree[D])
	}

	var globalIn []byte
	for t := 0; t < L; t++ {
		globalIn = append(globalIn, tables[t].TableRoot[:]...)
	}
	globalRoot = SHA3_256(globalIn)
	return
}
