package main

import (
	"encoding/binary"
	"encoding/gob"
	"fmt"
	"math/rand"
	"net"
	"os"
	"strings"
	"sync"

	"github.com/alexflint/go-arg"
	"lsh-accuracy/ann"
	"lsh-accuracy/hash"
)

type BucketShare struct {
	DataShare  []byte
	ProofShare []byte
	DirShare   []bool
}

type QueryMsg struct {
	Party   int
	P, L, S, K, D int
	BS      int
	TableOf  []int
	HashOf   []uint64
	Shares   []BucketShare
	IdxShare []uint32
	RShare   [16]byte
	OutMaskIds      []uint32
	OutMaskFreqs    []byte
	AliceHashMask   [32]byte
	AliceTagMask    [32]byte
	OutMaskTopkIds  []uint32
	OutMaskTopkHash [32]byte
	AliceBitsPhase1 []byte
	BobBitsPhase1   []byte
	AliceBitsPhase2 []byte
	BobBitsPhase2   []byte
}

type ReadyMsg struct{ OK bool }
type GoMsg struct{ Go bool }

type ResultMsg struct {
	Phase1Out       string
	Phase2Out       string
	OutMaskIds      []uint32
	OutMaskFreqs    []byte
	AliceHashMask   [32]byte
	AliceTagMask    [32]byte
	OutMaskTopkIds  []uint32
	OutMaskTopkHash [32]byte
}

type BucketCommit struct {
	Ciphertext []byte
	Proof      []byte
	Dir        []bool
	LeafHash   [32]byte
}

type queried struct {
	table int
	hash  uint64
}

func main() {
	var args struct {
		Dataset      string  `arg:"--dataset"        default:"../../../datasets/sift"`
		QueryIdx     int     `arg:"--query-idx"      default:"0"`
		Tables       int     `arg:"--tables"         default:"10"`
		Lattice      int     `arg:"--lattice"        default:"2"`
		SequenceType string  `arg:"--sequence-type"  default:"normal2"`
		HashSize     uint64  `arg:"--hash-size"      default:"17"`
		MaxCoord     int     `arg:"--max-coord"      default:"1000"`
		ProjMean     float64 `arg:"--proj-mean"      default:"887.7"`
		ProjStd      float64 `arg:"--proj-std"       default:"244.9"`
		MinDist      float64 `arg:"--min-dist"       default:"0.01"`
		MaxDist      float64 `arg:"--max-dist"       default:"1500"`
		Seed         int64   `arg:"--seed"           default:"99"`
		P            int     `arg:"--p"              default:"2"`
		K            int     `arg:"--k"              default:"10"`
		S            int     `arg:"--s"              default:"64"`
		D            int     `arg:"--depth"          default:"17"`
		IndexDir     string  `arg:"--index-dir"      default:".veriann-cache"`
		ServerA      string  `arg:"--server-a"       default:"localhost:15500"`
		ServerB      string  `arg:"--server-b"       default:"localhost:15502"`
		QSeed        int64   `arg:"--query-seed"     default:"7"`
	}
	arg.MustParse(&args)

	L := args.Tables
	P := args.P
	BS := P * args.S
	rng := rand.New(rand.NewSource(args.QSeed))

	data, _, _, err := ann.ReadDataset(args.Dataset)
	if err != nil {
		panic(err)
	}
	inputDim := data[0].Size()

	var radii []float64
	switch args.SequenceType {
	case "normal":
		radii = ann.GetNormalSequence(args.ProjMean, args.ProjStd, L)
	case "normal2":
		radii = ann.GetNormalSequence2(args.ProjMean, args.ProjStd, L)
	case "normal3":
		radii, _, _ = ann.GetNormalSequence3(args.MinDist, args.MaxDist, L)
	case "geometric":
		radii = ann.GetGeometricSequence(args.MinDist, args.MaxDist, L)
	default:
		panic("unknown sequence type")
	}

	hashes := make([]hash.Hash, L)
	rand.Seed(args.Seed)
	for t := 0; t < L; t++ {
		hashes[t] = hash.NewMultiLatticeHash(inputDim, args.Lattice, radii[t], float64(args.MaxCoord))
	}

	mask64 := (uint64(1) << args.HashSize) - 1

	committedTables := make([][]BucketCommit, L)
	for t := 0; t < L; t++ {
		f, err := os.Open(fmt.Sprintf("%s/committed_table_%d.gob", args.IndexDir, t))
		if err != nil {
			panic(fmt.Sprintf("committed_table_%d: %v", t, err))
		}
		gob.NewDecoder(f).Decode(&committedTables[t])
		f.Close()
	}

	var keysA, keysB [][16]byte
	loadGob(fmt.Sprintf("%s/table_keys_A.gob", args.IndexDir), &keysA)
	loadGob(fmt.Sprintf("%s/table_keys_B.gob", args.IndexDir), &keysB)

	rootBytes, _ := os.ReadFile(fmt.Sprintf("%s/merkle_root.bin", args.IndexDir))
	var globalRoot [32]byte
	copy(globalRoot[:], rootBytes)

	query := data[args.QueryIdx]
	var qBuckets []queried
	for t := 0; t < L; t++ {
		hvals := hashes[t].MultiHash(query, P)
		for _, hv := range hvals[:P] {
			qBuckets = append(qBuckets, queried{t, hv & mask64})
		}
	}
	fmt.Printf("Query idx=%d, %d buckets queried\n", args.QueryIdx, len(qBuckets))

	nBuckets := len(qBuckets)
	idxA := make([]uint32, nBuckets)
	idxB := make([]uint32, nBuckets)
	for i, qb := range qBuckets {
		actual := uint32(qb.hash & 0xFFFFFFFF)
		idxA[i] = randUint32(rng)
		idxB[i] = idxA[i] ^ actual
	}
	var rActual, rA, rB [16]byte
	randFill(rng, rActual[:])
	randFill(rng, rA[:])
	for j := range rB {
		rB[j] = rA[j] ^ rActual[j]
	}

	outMaskIds := make([]uint32, BS)
	outMaskFreqs := make([]byte, BS)
	var aliceHashMask, aliceTagMask [32]byte
	outMaskTopkIds := make([]uint32, args.K)
	var outMaskTopkHash [32]byte

	for i := range outMaskIds {
		outMaskIds[i] = randUint32(rng)
	}
	randFill(rng, outMaskFreqs)
	randFill(rng, aliceHashMask[:])
	randFill(rng, aliceTagMask[:])
	for i := range outMaskTopkIds {
		outMaskTopkIds[i] = randUint32(rng)
	}
	randFill(rng, outMaskTopkHash[:])

	sharesA := make([]BucketShare, nBuckets)
	sharesB := make([]BucketShare, nBuckets)
	for i, qb := range qBuckets {
		bc := &committedTables[qb.table][qb.hash]

		dA := randBytes(rng, len(bc.Ciphertext))
		dB := xorBytes(dA, bc.Ciphertext)

		pA := randBytes(rng, len(bc.Proof))
		pB := xorBytes(pA, bc.Proof)

		dirA := make([]bool, len(bc.Dir))
		dirB := make([]bool, len(bc.Dir))
		for j, d := range bc.Dir {
			b := rng.Intn(2) == 1
			dirA[j] = b
			dirB[j] = b != d
		}
		sharesA[i] = BucketShare{dA, pA, dirA}
		sharesB[i] = BucketShare{dB, pB, dirB}
	}

	aBits1 := buildPhase1Alice(qBuckets, sharesA, idxA, rA, keysA,
		outMaskIds, outMaskFreqs, aliceHashMask, aliceTagMask, args.D)
	bBits1 := buildPhase1Bob(qBuckets, sharesB, idxB, rB, keysB, args.D)

	aBits2 := buildPhase2Alice(outMaskIds, outMaskFreqs, aliceHashMask, aliceTagMask,
		outMaskTopkIds, outMaskTopkHash)
	bBits2Dummy := []byte{}

	msgA := QueryMsg{
		Party: 1, P: P, L: L, S: args.S, K: args.K, D: args.D, BS: BS,
		TableOf: tablesOf(qBuckets), HashOf: hashesOf(qBuckets),
		Shares: sharesA, IdxShare: idxA, RShare: rA,
		OutMaskIds: outMaskIds, OutMaskFreqs: outMaskFreqs,
		AliceHashMask: aliceHashMask, AliceTagMask: aliceTagMask,
		OutMaskTopkIds: outMaskTopkIds, OutMaskTopkHash: outMaskTopkHash,
		AliceBitsPhase1: aBits1, BobBitsPhase1: bBits1,
		AliceBitsPhase2: aBits2, BobBitsPhase2: bBits2Dummy,
	}
	msgB := QueryMsg{
		Party: 2, P: P, L: L, S: args.S, K: args.K, D: args.D, BS: BS,
		TableOf: tablesOf(qBuckets), HashOf: hashesOf(qBuckets),
		Shares: sharesB, IdxShare: idxB, RShare: rB,
		AliceBitsPhase1: aBits1, BobBitsPhase1: bBits1,
		AliceBitsPhase2: aBits2, BobBitsPhase2: bBits2Dummy,
	}

	var resA, resB ResultMsg
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); resA = talkToServer(args.ServerA, msgA) }()
	go func() { defer wg.Done(); resB = talkToServer(args.ServerB, msgB) }()
	wg.Wait()

	verify(resB, resA, args.K, BS, globalRoot)
}

func talkToServer(addr string, msg QueryMsg) ResultMsg {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		panic(fmt.Sprintf("connect %s: %v", addr, err))
	}
	defer conn.Close()
	enc := gob.NewEncoder(conn)
	dec := gob.NewDecoder(conn)

	enc.Encode(msg)

	var ready ReadyMsg
	dec.Decode(&ready)
	if !ready.OK {
		panic("server not ready")
	}
	fmt.Printf("[client→party%d] ready, sending go\n", msg.Party)

	enc.Encode(GoMsg{Go: true})

	var result ResultMsg
	dec.Decode(&result)
	fmt.Printf("[client] received result from party %d\n", msg.Party)
	return result
}

func buildPhase1Alice(
	qBuckets []queried,
	shares []BucketShare,
	idxShare []uint32,
	rShare [16]byte,
	keysA [][16]byte,
	outMaskIds []uint32, outMaskFreqs []byte,
	aliceHashMask, aliceTagMask [32]byte,
	D int,
) []byte {
	var bits []byte
	for i, qb := range qBuckets {

		pushBytes(&bits, keysA[qb.table][:], 8)

		iv := deriveIV(qb.hash)
		pushBytes(&bits, iv[:], 8)

		pushBytes(&bits, shares[i].DataShare, 8)

		pushU32(&bits, idxShare[i])

		pushBytes(&bits, rShare[:], 8)

		pushBytes(&bits, shares[i].ProofShare, 8)

		for _, d := range shares[i].DirShare {
			if d { bits = append(bits, 1) } else { bits = append(bits, 0) }
		}
	}

	for _, v := range outMaskIds    { pushU32(&bits, v) }
	for _, v := range outMaskFreqs  { pushByte(&bits, v) }
	pushBytes(&bits, aliceHashMask[:], 8)
	pushBytes(&bits, aliceTagMask[:], 8)
	return bits
}

func buildPhase1Bob(
	qBuckets []queried,
	shares []BucketShare,
	idxShare []uint32,
	rShare [16]byte,
	keysB [][16]byte,
	D int,
) []byte {
	var bits []byte
	zeros16 := make([]byte, 16)
	for i, qb := range qBuckets {
		pushBytes(&bits, keysB[qb.table][:], 8)
		pushBytes(&bits, zeros16, 8)
		pushBytes(&bits, shares[i].DataShare, 8)
		pushU32(&bits, idxShare[i])
		pushBytes(&bits, rShare[:], 8)
		pushBytes(&bits, shares[i].ProofShare, 8)
		for _, d := range shares[i].DirShare {
			if d { bits = append(bits, 1) } else { bits = append(bits, 0) }
		}
	}
	return bits
}

func buildPhase2Alice(
	outMaskIds []uint32, outMaskFreqs []byte,
	aliceHashMask, aliceTagMask [32]byte,
	outMaskTopkIds []uint32, outMaskTopkHash [32]byte,
) []byte {
	var bits []byte
	for _, v := range outMaskIds    { pushU32(&bits, v) }
	for _, v := range outMaskFreqs  { pushByte(&bits, v) }
	pushBytes(&bits, aliceHashMask[:], 8)
	pushBytes(&bits, aliceTagMask[:], 8)
	for _, v := range outMaskTopkIds { pushU32(&bits, v) }
	pushBytes(&bits, outMaskTopkHash[:], 8)
	return bits
}

func verify(bob, alice ResultMsg, k, BS int, globalRoot [32]byte) {
	p1bits := parseBits(bob.Phase1Out)
	p2bits := parseBits(bob.Phase2Out)

	offset := 0
	maskedIds := make([]uint32, BS)
	for i := range maskedIds {
		maskedIds[i] = unpackU32(p1bits, offset) ^ alice.OutMaskIds[i]
		offset += 32
	}
	maskedFreqs := make([]byte, BS)
	for i := range maskedFreqs {
		maskedFreqs[i] = unpackByte(p1bits, offset) ^ alice.OutMaskFreqs[i]
		offset += 8
	}
	var blobXored, maskedTag [32]byte
	for i := 0; i < 32; i++ {
		blobXored[i] = unpackByte(p1bits, offset+i*8) ^ alice.AliceHashMask[i]
	}
	offset += 256
	for i := 0; i < 32; i++ {
		maskedTag[i] = unpackByte(p1bits, offset+i*8) ^ alice.AliceTagMask[i]
	}

	offset2 := 0
	topkIds := make([]uint32, k)
	for i := range topkIds {
		topkIds[i] = unpackU32(p2bits, offset2) ^ alice.OutMaskTopkIds[i]
		offset2 += 32
	}
	var finalHashXored [32]byte
	for i := 0; i < 32; i++ {
		finalHashXored[i] = unpackByte(p2bits, offset2+i*8) ^ alice.OutMaskTopkHash[i]
	}

	tag := maskedTag
	rt := globalRoot

	var hbuf []byte
	hbuf = append(hbuf, tag[:]...)
	for _, id := range maskedIds {
		var le [4]byte
		binary.LittleEndian.PutUint32(le[:], id)
		hbuf = append(hbuf, le[:]...)
	}
	hbuf = append(hbuf, maskedFreqs...)
	hashLocal := sha3_256(hbuf)

	var expectedBlob [32]byte
	for i := range expectedBlob {
		expectedBlob[i] = hashLocal[i] ^ rt[i]
	}

	if expectedBlob == blobXored {
		fmt.Println("✓ Phase-1 blob VERIFIED")
	} else {
		panic("✗ Phase-1 blob MISMATCH")
	}

	var fbuf []byte
	for _, id := range topkIds {
		var le [4]byte
		binary.LittleEndian.PutUint32(le[:], id)
		fbuf = append(fbuf, le[:]...)
	}
	fbuf = append(fbuf, tag[:]...)
	fbuf = append(fbuf, rt[:]...)
	expectedFinal := sha3_256(fbuf)

	if expectedFinal == finalHashXored {
		fmt.Println("✓ Phase-2 final hash VERIFIED")
	} else {
		panic("✗ Phase-2 final hash MISMATCH")
	}

	fmt.Printf("Top-%d IDs: %v\n", k, topkIds)
}

func pushBytes(bits *[]byte, data []byte, bitsPerByte int) {
	for _, b := range data {
		for bit := 0; bit < bitsPerByte; bit++ {
			*bits = append(*bits, (b>>bit)&1)
		}
	}
}

func pushU32(bits *[]byte, v uint32) {
	for bit := 0; bit < 32; bit++ {
		*bits = append(*bits, byte((v>>bit)&1))
	}
}

func pushByte(bits *[]byte, v byte) {
	for bit := 0; bit < 8; bit++ {
		*bits = append(*bits, (v>>bit)&1)
	}
}

func unpackU32(bits []byte, offset int) uint32 {
	var v uint32
	for i := 0; i < 32 && offset+i < len(bits); i++ {
		if bits[offset+i] != 0 {
			v |= 1 << i
		}
	}
	return v
}

func unpackByte(bits []byte, offset int) byte {
	var v byte
	for i := 0; i < 8 && offset+i < len(bits); i++ {
		if bits[offset+i] != 0 {
			v |= 1 << i
		}
	}
	return v
}

func parseBits(s string) []byte {
	parts := strings.Fields(s)
	bits := make([]byte, len(parts))
	for i, p := range parts {
		if p == "1" {
			bits[i] = 1
		}
	}
	return bits
}

func deriveIV(h uint64) [16]byte {
	var iv [16]byte
	binary.LittleEndian.PutUint64(iv[:8], h)
	return iv
}

func randBytes(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.Intn(256))
	}
	return b
}

func randFill(rng *rand.Rand, dst []byte) {
	for i := range dst {
		dst[i] = byte(rng.Intn(256))
	}
}

func randUint32(rng *rand.Rand) uint32 {
	return rng.Uint32()
}

func xorBytes(a, b []byte) []byte {
	c := make([]byte, len(a))
	for i := range c {
		c[i] = a[i] ^ b[i]
	}
	return c
}

func loadGob(path string, v any) {
	f, err := os.Open(path)
	if err != nil {
		panic(path + ": " + err.Error())
	}
	defer f.Close()
	gob.NewDecoder(f).Decode(v)
}

func tablesOf(qb []queried) []int {
	r := make([]int, len(qb))
	for i, b := range qb { r[i] = b.table }
	return r
}

func hashesOf(qb []queried) []uint64 {
	r := make([]uint64, len(qb))
	for i, b := range qb { r[i] = b.hash }
	return r
}
