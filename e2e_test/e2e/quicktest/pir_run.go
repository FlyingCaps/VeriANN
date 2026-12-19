package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"sync"
	"time"

	"veriann-e2e-test/e2e/pir"
)

func runPIR(args quicktestArgs) {
	L, D, S, P, K := args.L, args.D, args.S, args.P, fixedK
	BS := P * S
	N := uint64(1) << D

	vprintf("[pir] Config: L=%d D=%d S=%d K=%d P=%d → N=%d buckets/table BS=%d bpr=%d\n",
		L, D, S, K, P, N, BS, S*4)

	t0 := time.Now()
	tables, stateActual, globalRoot := pir.BuildTablesFromSeed(args.Seed, L, D, S)
	vprintf("[pir] tables built in %v   globalRoot=%x\n", time.Since(t0), globalRoot)

	qrng := rand.New(rand.NewSource(args.Seed + 1))
	Q := P * L
	queryPos := make([]uint64, Q)
	tableOf := make([]int, Q)
	for t := 0; t < L; t++ {
		seen := map[uint64]struct{}{}
		for i := 0; i < P; {
			h := uint64(qrng.Int63()) % N
			if _, dup := seen[h]; dup {
				continue
			}
			seen[h] = struct{}{}
			queryPos[t*P+i] = h
			tableOf[t*P+i] = t
			i++
		}
	}

	mrng := rand.New(rand.NewSource(args.Seed + 2))
	kAShares := make([][16]byte, L)
	kBShares := make([][16]byte, L)
	for t := 0; t < L; t++ {
		mrng.Read(kAShares[t][:])
		for j := 0; j < 16; j++ {
			kBShares[t][j] = kAShares[t][j] ^ tables[t].K[j]
		}
	}
	var stateA, stateB [16]byte
	mrng.Read(stateA[:])
	for j := 0; j < 16; j++ {
		stateB[j] = stateA[j] ^ stateActual[j]
	}

	outMaskIds := make([]uint32, BS)
	outMaskFreqs := make([]byte, BS)
	for i := range outMaskIds {
		outMaskIds[i] = mrng.Uint32()
	}
	mrng.Read(outMaskFreqs)
	var aliceHashMask [32]byte
	var aliceStateMask [16]byte
	mrng.Read(aliceHashMask[:])
	mrng.Read(aliceStateMask[:])
	outMaskTopkIds := make([]uint32, K)
	for i := range outMaskTopkIds {
		outMaskTopkIds[i] = mrng.Uint32()
	}
	var outMaskTopkHash [32]byte
	mrng.Read(outMaskTopkHash[:])

	t0 = time.Now()
	dpfKeysA := make([][]byte, Q)
	dpfKeysB := make([][]byte, Q)
	for qi := 0; qi < Q; qi++ {
		dpfKeysA[qi], dpfKeysB[qi] = pir.DPFGen(queryPos[qi], D)
	}
	vprintf("[pir] DPF keygen for %d queries: %v\n", Q, time.Since(t0))

	aBits2 := pir.BuildPhase2Alice(outMaskIds, outMaskFreqs,
		aliceHashMask, aliceStateMask, outMaskTopkIds, outMaskTopkHash)

	sharedDir, err := os.MkdirTemp("", "veriann-quicktest-")
	if err != nil { panic(err) }
	defer os.RemoveAll(sharedDir)
	os.MkdirAll(sharedDir, 0700)

	srvA, srvB := startTwoServers(args, sharedDir, "pir")
	defer func() {
		srvA.Process.Kill()
		srvB.Process.Kill()
	}()
	time.Sleep(500 * time.Millisecond)

	queryID := fmt.Sprintf("q%d", time.Now().UnixNano())

	commonFields := func(party int, dpfKeys [][]byte, kShares [][16]byte, stateShare [16]byte) QueryMsg {
		return QueryMsg{
			Mode:  pir.ModePIR,
			Party: party,
			P:     P, L: L, S: S, K: K, D: D, BS: BS,
			QueryID:    queryID,
			TableOf:    tableOf,
			Seed:       args.Seed,
			DPFKeys:    dpfKeys,
			KShares:    kShares,
			StateShare: stateShare,
			OutMaskIds:      outMaskIds,
			OutMaskFreqs:    outMaskFreqs,
			AliceHashMask:   aliceHashMask,
			AliceStateMask:  aliceStateMask,
			OutMaskTopkIds:  outMaskTopkIds,
			OutMaskTopkHash: outMaskTopkHash,
			AliceBitsPhase2: aBits2,
		}
	}
	msgA := commonFields(1, dpfKeysA, kAShares, stateA)
	msgB := commonFields(2, dpfKeysB, kBShares, stateB)

	var resA, resB ResultMsg
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); resA = talkToServer(fmt.Sprintf("localhost:%d", args.ClientPortA), msgA) }()
	go func() { defer wg.Done(); resB = talkToServer(fmt.Sprintf("localhost:%d", args.ClientPortB), msgB) }()
	wg.Wait()

	verifyPIR(resB, resA, K, BS, globalRoot)
	printTimings(resA, resB)
}

func startTwoServers(args quicktestArgs, workDir, mode string) (*exec.Cmd, *exec.Cmd) {
	mk := func(party int, port int) *exec.Cmd {
		cmd := exec.Command(args.ServerBin,
			"--party", fmt.Sprintf("%d", party),
			"--client-port", fmt.Sprintf("%d", port),
			"--gc-port", fmt.Sprintf("%d", args.GCPort),
			"--gc-peer", "127.0.0.1",
			"--pir-circuit-phase1", args.PIRCircuitP1,
			"--pir-circuit-phase2", args.PIRCircuitP2,
			"--circuit-phase1", args.CircuitP1,
			"--circuit-phase2", args.CircuitP2,
			"--runner", args.Runner,
			"--work-dir", workDir,
		)
		if verbose {
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
		} else {
			cmd.Stdout = io.Discard
			cmd.Stderr = io.Discard
		}
		return cmd
	}
	srvA := mk(1, args.ClientPortA)
	srvB := mk(2, args.ClientPortB)
	if err := srvA.Start(); err != nil {
		panic("start server A: " + err.Error())
	}
	if err := srvB.Start(); err != nil {
		srvA.Process.Kill()
		panic("start server B: " + err.Error())
	}
	return srvA, srvB
}

func verifyPIR(bob, alice ResultMsg, K, BS int, globalRoot [32]byte) {
	p1bits := pir.ParseBits(bob.Phase1Out)
	p2bits := pir.ParseBits(bob.Phase2Out)

	off := 0
	maskedIds := make([]uint32, BS)
	for i := range maskedIds {
		maskedIds[i] = pir.UnpackU32(p1bits, off) ^ alice.OutMaskIds[i]
		off += 32
	}
	maskedFreqs := make([]byte, BS)
	for i := range maskedFreqs {
		maskedFreqs[i] = pir.UnpackByte(p1bits, off) ^ alice.OutMaskFreqs[i]
		off += 8
	}
	var blobXored [32]byte
	for i := 0; i < 32; i++ {
		blobXored[i] = pir.UnpackByte(p1bits, off+i*8) ^ alice.AliceHashMask[i]
	}
	off += 256
	var stateUnmasked [16]byte
	for i := 0; i < 16; i++ {
		stateUnmasked[i] = pir.UnpackByte(p1bits, off+i*8) ^ alice.AliceStateMask[i]
	}

	off2 := 0
	topkIds := make([]uint32, K)
	for i := range topkIds {
		topkIds[i] = pir.UnpackU32(p2bits, off2) ^ alice.OutMaskTopkIds[i]
		off2 += 32
	}
	var finalHashXored [32]byte
	for i := 0; i < 32; i++ {
		finalHashXored[i] = pir.UnpackByte(p2bits, off2+i*8) ^ alice.OutMaskTopkHash[i]
	}

	hbuf := make([]byte, 0, 16+BS*4+BS)
	hbuf = append(hbuf, stateUnmasked[:]...)
	for _, id := range maskedIds {
		var le [4]byte
		binary.LittleEndian.PutUint32(le[:], id)
		hbuf = append(hbuf, le[:]...)
	}
	hbuf = append(hbuf, maskedFreqs...)
	hashLocal := pir.SHA3_256(hbuf)

	var expectedBlob [32]byte
	for i := range expectedBlob {
		expectedBlob[i] = hashLocal[i] ^ globalRoot[i]
	}
	if expectedBlob == blobXored {
		fmt.Println("✓ Phase-1 blob VERIFIED")
	} else {
		panic("✗ Phase-1 blob MISMATCH")
	}

	fbuf := make([]byte, 0, K*4+16+32)
	for _, id := range topkIds {
		var le [4]byte
		binary.LittleEndian.PutUint32(le[:], id)
		fbuf = append(fbuf, le[:]...)
	}
	fbuf = append(fbuf, stateUnmasked[:]...)
	fbuf = append(fbuf, globalRoot[:]...)
	expectedFinal := pir.SHA3_256(fbuf)

	if expectedFinal == finalHashXored {
		fmt.Println("✓ Phase-2 final hash VERIFIED")
	} else {
		panic("✗ Phase-2 final hash MISMATCH")
	}
}
