package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/gob"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/alexflint/go-arg"
	"veriann-e2e-test/e2e/pir"
)

type (
	BucketShare = pir.BucketShare
	QueryMsg    = pir.QueryMsg
	ReadyMsg    = pir.ReadyMsg
	GoMsg       = pir.GoMsg
	ResultMsg   = pir.ResultMsg
)

var verbose = os.Getenv("QT_VERBOSE") != ""

func vprintf(format string, args ...interface{}) {
	if verbose {
		fmt.Printf(format, args...)
	}
}

func printTimings(resA, resB ResultMsg) {
	maxU := func(a, b uint64) uint64 {
		if a > b {
			return a
		}
		return b
	}
	pir := maxU(resA.PIRTimeUs, resB.PIRTimeUs)
	online := maxU(resA.Phase1OnlineUs, resB.Phase1OnlineUs) +
		maxU(resA.Phase2OnlineUs, resB.Phase2OnlineUs)
	offline := maxU(resA.Phase1OfflineUs, resB.Phase1OfflineUs) +
		maxU(resA.Phase2OfflineUs, resB.Phase2OfflineUs)
	fmt.Printf("online:     %.2f ms\n", float64(pir+online)/1000)
	fmt.Printf("GC offline: %.2f ms\n", float64(offline)/1000)
}

type bucket struct {
	plain      []uint32
	ciphertext []byte
	proof      []byte
	dir        []bool
}

type quicktestArgs struct {
	Mode    string `arg:"--mode"    default:"pir"`
	P       int    `arg:"--p"       default:"2"`
	L       int    `arg:"--l"       default:"4"`
	S       int    `arg:"--s"       default:"8"`
	D       int    `arg:"--d"       default:"17"`
	Threads int    `arg:"--threads" default:"4"`
	Seed    int64  `arg:"--seed"    default:"42"`

	CircuitP1    string `arg:"--circuit-phase1"     default:"../../build/postprocessing_simple.txt"`
	CircuitP2    string `arg:"--circuit-phase2"     default:"../../build/level4_mono.txt"`
	PIRCircuitP1 string `arg:"--pir-circuit-phase1" default:"../../build/pir_full_phase1.txt"`
	PIRCircuitP2 string `arg:"--pir-circuit-phase2" default:"../../build/pir_full_phase2.txt"`

	Runner    string `arg:"--runner"     default:"../../build/run_ag2pc_generic"`
	ServerBin string `arg:"--server-bin" default:"./server_bin"`

	GCPort      int `arg:"--gc-port"       default:"15501"`
	ClientPortA int `arg:"--client-port-a" default:"15500"`
	ClientPortB int `arg:"--client-port-b" default:"15507"`
}

const fixedK = 10

func main() {
	var args quicktestArgs
	arg.MustParse(&args)

	os.Setenv("AG2PC_THREADS", fmt.Sprintf("%d", args.Threads))

	switch args.Mode {
	case pir.ModePIR:
		runPIR(args)
	case pir.ModeNoPIR:
		runNoPIR(args)
	default:
		fmt.Fprintf(os.Stderr, "unknown --mode %q (expected %s or %s)\n",
			args.Mode, pir.ModePIR, pir.ModeNoPIR)
		os.Exit(2)
	}
}

func runNoPIR(args quicktestArgs) {

	rng := rand.New(rand.NewSource(args.Seed))
	qrng := rand.New(rand.NewSource(args.Seed + 1))

	L, D, S, K, P := args.L, args.D, args.S, fixedK, args.P
	N := 1 << D
	BS := P * S

	vprintf("Config: L=%d D=%d S=%d K=%d P=%d → N=%d buckets/table BS=%d\n",
		L, D, S, K, P, N, BS)

	type tableCommit struct {
		keysA    [16]byte
		keysB    [16]byte
		buckets  []bucket
		tableRoot [32]byte
	}
	tables := make([]tableCommit, L)

	var tableRoots [][32]byte
	for t := 0; t < L; t++ {

		var K_t [16]byte
		randFill(rng, K_t[:])
		randFill(rng, tables[t].keysA[:])
		for j := range tables[t].keysB {
			tables[t].keysB[j] = tables[t].keysA[j] ^ K_t[j]
		}

		tables[t].buckets = make([]bucket, N)
		leaves := make([][32]byte, N)

		for h := 0; h < N; h++ {

			plain := make([]uint32, S)
			for j := range plain {
				plain[j] = rng.Uint32()
			}
			tables[t].buckets[h].plain = plain

			plainBytes := make([]byte, S*4)
			for j, id := range plain {
				binary.LittleEndian.PutUint32(plainBytes[j*4:], id)
			}

			var iv [16]byte
			binary.LittleEndian.PutUint64(iv[:8], uint64(h))

			tables[t].buckets[h].ciphertext = aesCTR(K_t, iv, plainBytes)

			var hLE4 [4]byte
			binary.LittleEndian.PutUint32(hLE4[:], uint32(h))
			leafIn := make([]byte, 0, 4+len(plainBytes)+16)
			leafIn = append(leafIn, hLE4[:]...)
			leafIn = append(leafIn, plainBytes...)
			leafIn = append(leafIn, K_t[:]...)
			leaves[h] = pir.SHA3_256(leafIn)
		}

		tree := make([][][32]byte, D+1)
		tree[0] = leaves
		for layer := 1; layer <= D; layer++ {
			prev := tree[layer-1]
			cur := make([][32]byte, len(prev)/2)
			for i := range cur {
				var concat [64]byte
				copy(concat[:32], prev[2*i][:])
				copy(concat[32:], prev[2*i+1][:])
				cur[i] = pir.SHA3_256(concat[:])
			}
			tree[layer] = cur
		}
		tables[t].tableRoot = tree[D][0]
		tableRoots = append(tableRoots, tables[t].tableRoot)

		for h := 0; h < N; h++ {
			bc := &tables[t].buckets[h]
			bc.proof = make([]byte, D*32)
			bc.dir = make([]bool, D)
			for layer := 0; layer < D; layer++ {
				idx := h >> layer
				sib := idx ^ 1
				copy(bc.proof[layer*32:], tree[layer][sib][:])
				bc.dir[layer] = (idx & 1) == 1
			}
		}
		vprintf("  Table %d committed, root=%x\n", t, tables[t].tableRoot)
	}

	var globalIn []byte
	for _, r := range tableRoots {
		globalIn = append(globalIn, r[:]...)
	}
	var globalRoot [32]byte
	globalRoot = pir.SHA3_256(globalIn)
	vprintf("Global root: %x\n", globalRoot)

	var qBuckets []queried
	for t := 0; t < L; t++ {
		for i := 0; i < P; i++ {
			h := uint64(qrng.Intn(N))
			qBuckets = append(qBuckets, queried{t, h})
		}
	}

	nBuckets := len(qBuckets)
	idxA := make([]uint32, nBuckets)
	idxB := make([]uint32, nBuckets)
	for i, qb := range qBuckets {
		actual := uint32(qb.hash & 0xFFFFFFFF)
		idxA[i] = qrng.Uint32()
		idxB[i] = idxA[i] ^ actual
	}
	var rActual, rA, rB [16]byte
	randFill(qrng, rActual[:])
	randFill(qrng, rA[:])
	for j := range rB {
		rB[j] = rA[j] ^ rActual[j]
	}

	outMaskIds := make([]uint32, BS)
	outMaskFreqs := make([]byte, BS)
	var aliceHashMask, aliceTagMask [32]byte
	outMaskTopkIds := make([]uint32, K)
	var outMaskTopkHash [32]byte
	for i := range outMaskIds {
		outMaskIds[i] = qrng.Uint32()
	}
	randFill(qrng, outMaskFreqs)
	randFill(qrng, aliceHashMask[:])
	randFill(qrng, aliceTagMask[:])
	for i := range outMaskTopkIds {
		outMaskTopkIds[i] = qrng.Uint32()
	}
	randFill(qrng, outMaskTopkHash[:])

	sharesA := make([]BucketShare, nBuckets)
	sharesB := make([]BucketShare, nBuckets)
	for i, qb := range qBuckets {
		bc := &tables[qb.table].buckets[int(qb.hash)]

		dA := randBytes(qrng, len(bc.ciphertext))
		dB := xorBytes(dA, bc.ciphertext)

		pA := randBytes(qrng, len(bc.proof))
		pB := xorBytes(pA, bc.proof)

		dirA := make([]bool, len(bc.dir))
		dirB := make([]bool, len(bc.dir))
		for j, d := range bc.dir {
			b := qrng.Intn(2) == 1
			dirA[j] = b
			dirB[j] = b != d
		}
		sharesA[i] = BucketShare{dA, pA, dirA}
		sharesB[i] = BucketShare{dB, pB, dirB}
	}

	keysA := make([][16]byte, L)
	keysB := make([][16]byte, L)
	for t := 0; t < L; t++ {
		keysA[t] = tables[t].keysA
		keysB[t] = tables[t].keysB
	}

	aBits1 := buildPhase1Alice(qBuckets, sharesA, idxA, rA, keysA,
		outMaskIds, outMaskFreqs, aliceHashMask, aliceTagMask, D)
	bBits1 := buildPhase1Bob(qBuckets, sharesB, idxB, rB, keysB, D)
	aBits2 := buildPhase2Alice(outMaskIds, outMaskFreqs, aliceHashMask, aliceTagMask,
		outMaskTopkIds, outMaskTopkHash)

	tableOf := make([]int, nBuckets)
	hashOf := make([]uint64, nBuckets)
	for i, qb := range qBuckets {
		tableOf[i] = qb.table
		hashOf[i] = qb.hash
	}

	msgA := QueryMsg{
		Mode: pir.ModeNoPIR,
		Party: 1, P: P, L: L, S: S, K: K, D: D, BS: BS,
		TableOf: tableOf, HashOf: hashOf,
		Shares: sharesA, IdxShare: idxA, RShare: rA,
		OutMaskIds: outMaskIds, OutMaskFreqs: outMaskFreqs,
		AliceHashMask: aliceHashMask, AliceTagMask: aliceTagMask,
		OutMaskTopkIds: outMaskTopkIds, OutMaskTopkHash: outMaskTopkHash,
		AliceBitsPhase1: aBits1, BobBitsPhase1: bBits1,
		AliceBitsPhase2: aBits2,
	}
	msgB := QueryMsg{
		Mode: pir.ModeNoPIR,
		Party: 2, P: P, L: L, S: S, K: K, D: D, BS: BS,
		TableOf: tableOf, HashOf: hashOf,
		Shares: sharesB, IdxShare: idxB, RShare: rB,
		AliceBitsPhase1: aBits1, BobBitsPhase1: bBits1,
		AliceBitsPhase2: aBits2,
	}

	workA, workB := "/tmp/qt_server_A", "/tmp/qt_server_B"
	os.MkdirAll(workA, 0700)
	os.MkdirAll(workB, 0700)

	srvA := exec.Command(args.ServerBin,
		"--party", "1",
		"--client-port", fmt.Sprintf("%d", args.ClientPortA),
		"--gc-port", fmt.Sprintf("%d", args.GCPort),
		"--gc-peer", "127.0.0.1",
		"--index-dir", "/tmp",
		"--circuit-phase1", args.CircuitP1,
		"--circuit-phase2", args.CircuitP2,
		"--runner", args.Runner,
		"--work-dir", workA,
	)
	if verbose {
		srvA.Stdout = os.Stdout
		srvA.Stderr = os.Stderr
	} else {
		srvA.Stdout = io.Discard
		srvA.Stderr = io.Discard
	}

	srvB := exec.Command(args.ServerBin,
		"--party", "2",
		"--client-port", fmt.Sprintf("%d", args.ClientPortB),
		"--gc-port", fmt.Sprintf("%d", args.GCPort),
		"--gc-peer", "127.0.0.1",
		"--index-dir", "/tmp",
		"--circuit-phase1", args.CircuitP1,
		"--circuit-phase2", args.CircuitP2,
		"--runner", args.Runner,
		"--work-dir", workB,
	)
	if verbose {
		srvB.Stdout = os.Stdout
		srvB.Stderr = os.Stderr
	} else {
		srvB.Stdout = io.Discard
		srvB.Stderr = io.Discard
	}

	if err := srvA.Start(); err != nil {
		panic("start server A: " + err.Error())
	}
	if err := srvB.Start(); err != nil {
		srvA.Process.Kill()
		panic("start server B: " + err.Error())
	}
	defer func() {
		srvA.Process.Kill()
		srvB.Process.Kill()
	}()

	time.Sleep(500 * time.Millisecond)

	var resA, resB ResultMsg
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		resA = talkToServer(fmt.Sprintf("localhost:%d", args.ClientPortA), msgA)
	}()
	go func() {
		defer wg.Done()
		resB = talkToServer(fmt.Sprintf("localhost:%d", args.ClientPortB), msgB)
	}()
	wg.Wait()

	verify(resB, resA, K, BS, globalRoot)
	printTimings(resA, resB)
}

func talkToServer(addr string, msg QueryMsg) ResultMsg {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		panic("connect " + addr + ": " + err.Error())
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
	vprintf("[client→party%d] ready, sending go\n", msg.Party)
	enc.Encode(GoMsg{Go: true})

	var result ResultMsg
	dec.Decode(&result)
	vprintf("[client] result from party %d\n", msg.Party)
	return result
}

type queried struct {
	table int
	hash  uint64
}

func buildPhase1Alice(
	qBuckets []queried, shares []BucketShare,
	idxShare []uint32, rShare [16]byte, keysA [][16]byte,
	outMaskIds []uint32, outMaskFreqs []byte,
	aliceHashMask, aliceTagMask [32]byte, D int,
) []byte {
	var bits []byte
	for i, qb := range qBuckets {
		pir.PushBytes(&bits, keysA[qb.table][:])
		iv := deriveIV(qb.hash)
		pir.PushBytes(&bits, iv[:])
		pir.PushBytes(&bits, shares[i].DataShare)
		pir.PushU32(&bits, idxShare[i])
		pir.PushBytes(&bits, rShare[:])
		pir.PushBytes(&bits, shares[i].ProofShare)
		for _, d := range shares[i].DirShare {
			if d {
				bits = append(bits, 1)
			} else {
				bits = append(bits, 0)
			}
		}
	}
	for _, v := range outMaskIds {
		pir.PushU32(&bits, v)
	}
	for _, v := range outMaskFreqs {
		pir.PushByte(&bits, v)
	}
	pir.PushBytes(&bits, aliceHashMask[:])
	pir.PushBytes(&bits, aliceTagMask[:])
	return bits
}

func buildPhase1Bob(
	qBuckets []queried, shares []BucketShare,
	idxShare []uint32, rShare [16]byte, keysB [][16]byte, D int,
) []byte {
	var bits []byte
	zeros16 := make([]byte, 16)
	for i, qb := range qBuckets {
		pir.PushBytes(&bits, keysB[qb.table][:])
		pir.PushBytes(&bits, zeros16)
		pir.PushBytes(&bits, shares[i].DataShare)
		pir.PushU32(&bits, idxShare[i])
		pir.PushBytes(&bits, rShare[:])
		pir.PushBytes(&bits, shares[i].ProofShare)
		for _, d := range shares[i].DirShare {
			if d {
				bits = append(bits, 1)
			} else {
				bits = append(bits, 0)
			}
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
	for _, v := range outMaskIds {
		pir.PushU32(&bits, v)
	}
	for _, v := range outMaskFreqs {
		pir.PushByte(&bits, v)
	}
	pir.PushBytes(&bits, aliceHashMask[:])
	pir.PushBytes(&bits, aliceTagMask[:])
	for _, v := range outMaskTopkIds {
		pir.PushU32(&bits, v)
	}
	pir.PushBytes(&bits, outMaskTopkHash[:])
	return bits
}

func verify(bob, alice ResultMsg, k, BS int, globalRoot [32]byte) {
	p1bits := pir.ParseBits(bob.Phase1Out)
	p2bits := pir.ParseBits(bob.Phase2Out)

	offset := 0
	maskedIds := make([]uint32, BS)
	for i := range maskedIds {
		maskedIds[i] = pir.UnpackU32(p1bits, offset) ^ alice.OutMaskIds[i]
		offset += 32
	}
	maskedFreqs := make([]byte, BS)
	for i := range maskedFreqs {
		maskedFreqs[i] = pir.UnpackByte(p1bits, offset) ^ alice.OutMaskFreqs[i]
		offset += 8
	}
	var blobXored, maskedTag [32]byte
	for i := 0; i < 32; i++ {
		blobXored[i] = pir.UnpackByte(p1bits, offset+i*8) ^ alice.AliceHashMask[i]
	}
	offset += 256
	for i := 0; i < 32; i++ {
		maskedTag[i] = pir.UnpackByte(p1bits, offset+i*8) ^ alice.AliceTagMask[i]
	}

	offset2 := 0
	topkIds := make([]uint32, k)
	for i := range topkIds {
		topkIds[i] = pir.UnpackU32(p2bits, offset2) ^ alice.OutMaskTopkIds[i]
		offset2 += 32
	}
	var finalHashXored [32]byte
	for i := 0; i < 32; i++ {
		finalHashXored[i] = pir.UnpackByte(p2bits, offset2+i*8) ^ alice.OutMaskTopkHash[i]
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
	hashLocal := pir.SHA3_256(hbuf)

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
	expectedFinal := pir.SHA3_256(fbuf)

	if expectedFinal == finalHashXored {
		fmt.Println("✓ Phase-2 final hash VERIFIED")
	} else {
		panic("✗ Phase-2 final hash MISMATCH")
	}
	vprintf("Top-%d IDs: %v\n", k, topkIds)
}

func aesCTR(key [16]byte, iv [16]byte, src []byte) []byte {
	ctr := iv
	hi := binary.BigEndian.Uint64(ctr[8:16])
	hi += 77777
	binary.BigEndian.PutUint64(ctr[8:16], hi)
	block, _ := aes.NewCipher(key[:])
	dst := make([]byte, len(src))
	cipher.NewCTR(block, ctr[:]).XORKeyStream(dst, src)
	return dst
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

func xorBytes(a, b []byte) []byte {
	c := make([]byte, len(a))
	for i := range c {
		c[i] = a[i] ^ b[i]
	}
	return c
}
