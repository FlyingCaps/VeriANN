package main

import (
	"bufio"
	"bytes"
	"encoding/gob"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/alexflint/go-arg"
	"veriann-e2e-test/e2e/pir"
)

var verbose = os.Getenv("QT_VERBOSE") != ""

func vprintf(format string, args ...interface{}) {
	if verbose {
		fmt.Printf(format, args...)
	}
}

type (
	BucketShare = pir.BucketShare
	QueryMsg    = pir.QueryMsg
	ReadyMsg    = pir.ReadyMsg
	GoMsg       = pir.GoMsg
	ResultMsg   = pir.ResultMsg
)

type tableCacheKey struct {
	seed    int64
	L, D, S int
}

var (
	tableMu        sync.Mutex
	tableCachedKey tableCacheKey
	tableCached    []pir.Table
)

func getTables(seed int64, L, D, S int) []pir.Table {
	key := tableCacheKey{seed, L, D, S}
	tableMu.Lock()
	defer tableMu.Unlock()
	if tableCached != nil && tableCachedKey == key {
		return tableCached
	}
	vprintf("[server] (re)building tables: seed=%d L=%d D=%d S=%d\n", seed, L, D, S)
	t0 := time.Now()
	tables, _, _ := pir.BuildTablesFromSeed(seed, L, D, S)
	vprintf("[server] tables built in %v\n", time.Since(t0))
	tableCachedKey = key
	tableCached = tables
	return tables
}

func main() {
	var args struct {
		Party                int    `arg:"--party,required"`
		ClientPort           int    `arg:"--client-port"           default:"15500"`
		GCPort               int    `arg:"--gc-port"               default:"15501"`
		GCPeer               string `arg:"--gc-peer"               default:"127.0.0.1"`
		IndexDir             string `arg:"--index-dir"             default:".veriann-cache"`
		CircuitPhase1        string `arg:"--circuit-phase1"`
		CircuitPhase2        string `arg:"--circuit-phase2"`
		PIRCircuitPhase1     string `arg:"--pir-circuit-phase1"`
		PIRCircuitPhase2     string `arg:"--pir-circuit-phase2"`
		Runner               string `arg:"--runner"                default:"./build/run_ag2pc_generic"`
		WorkDir              string `arg:"--work-dir"              default:"/tmp/e2e_server"`
	}
	arg.MustParse(&args)
	os.MkdirAll(args.WorkDir, 0700)

	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", args.ClientPort))
	if err != nil {
		panic(err)
	}
	vprintf("[party%d] listening on :%d\n", args.Party, args.ClientPort)

	for {
		conn, err := ln.Accept()
		if err != nil {
			fmt.Println("accept error:", err)
			continue
		}
		go handleQuery(conn, args.Party, args.GCPort, args.GCPeer,
			args.IndexDir,
			args.CircuitPhase1, args.CircuitPhase2,
			args.PIRCircuitPhase1, args.PIRCircuitPhase2,
			args.Runner, args.WorkDir)
	}
}

func handleQuery(conn net.Conn, party, gcPort int, gcPeer, indexDir,
	circuit1, circuit2, pirCircuit1, pirCircuit2, runner, workDir string) {

	defer conn.Close()
	dec := gob.NewDecoder(conn)
	enc := gob.NewEncoder(conn)

	var msg QueryMsg
	if err := dec.Decode(&msg); err != nil {
		fmt.Println("decode error:", err)
		return
	}
	if msg.Mode == "" {
		msg.Mode = pir.ModeNoPIR
	}
	vprintf("[party%d] received query mode=%s P=%d L=%d S=%d K=%d D=%d BS=%d\n",
		party, msg.Mode, msg.P, msg.L, msg.S, msg.K, msg.D, msg.BS)

	if msg.QueryID == "" {
		msg.QueryID = fmt.Sprintf("q%d", time.Now().UnixNano())
	}
	qDir := filepath.Join(workDir, msg.QueryID)
	os.MkdirAll(qDir, 0700)

	p1alice := filepath.Join(qDir, "p1_alice.txt")
	p1bob   := filepath.Join(qDir, "p1_bob.txt")
	p2alice := filepath.Join(qDir, "p2_alice.txt")
	p2bob   := filepath.Join(qDir, "p2_bob.txt")
	p1out   := filepath.Join(qDir, "p1_out.txt")
	p2out   := filepath.Join(qDir, "p2_out.txt")
	bar1    := filepath.Join(qDir, "bar1")
	bar2    := filepath.Join(qDir, "bar2")

	var c1, c2 string
	switch msg.Mode {
	case pir.ModePIR:
		c1, c2 = pirCircuit1, pirCircuit2
		if c1 == "" || c2 == "" {
			panic("pir mode requested but --pir-circuit-phase1/-2 not set")
		}
		buildAndWritePIRPhase1(party, &msg, p1alice, p1bob)
	default:
		c1, c2 = circuit1, circuit2
		if c1 == "" || c2 == "" {
			panic("nopir mode requested but --circuit-phase1/-2 not set")
		}
		writeBitsFile(p1alice, msg.AliceBitsPhase1)
		writeBitsFile(p1bob, msg.BobBitsPhase1)
	}
	writeBitsFile(p2alice, msg.AliceBitsPhase2)

	writeBitsFile(p2bob, nil)

	enc.Encode(ReadyMsg{OK: true})

	var go1 GoMsg
	dec.Decode(&go1)

	vprintf("[party%d] starting Phase-1 GC on port %d (circuit=%s)\n", party, gcPort, c1)
	p1Off, p1On := runGC(runner, party, gcPort, gcPeer, c1, p1alice, p1bob, p1out, bar1)

	writeBitsFile(p2bob, readBitsFile(p1out))

	vprintf("[party%d] starting Phase-2 GC on port %d (circuit=%s)\n", party, gcPort+3, c2)
	p2Off, p2On := runGC(runner, party, gcPort+3, gcPeer, c2, p2alice, p2bob, p2out, bar2)

	var result ResultMsg
	if party == 2 {
		result.Phase1Out = readTextFile(p1out)
		result.Phase2Out = readTextFile(p2out)
	} else {
		result.OutMaskIds      = msg.OutMaskIds
		result.OutMaskFreqs    = msg.OutMaskFreqs
		result.AliceHashMask   = msg.AliceHashMask
		result.AliceTagMask    = msg.AliceTagMask
		result.AliceStateMask  = msg.AliceStateMask
		result.OutMaskTopkIds  = msg.OutMaskTopkIds
		result.OutMaskTopkHash = msg.OutMaskTopkHash
	}
	result.PIRTimeUs = pirTimeUs.get(msg.QueryID)
	result.Phase1OfflineUs = p1Off
	result.Phase1OnlineUs = p1On
	result.Phase2OfflineUs = p2Off
	result.Phase2OnlineUs = p2On
	enc.Encode(result)
	vprintf("[party%d] query done\n", party)
}

var pirTimeUs = newPIRStore()

type pirStore struct {
	mu sync.Mutex
	m  map[string]uint64
}

func newPIRStore() *pirStore { return &pirStore{m: map[string]uint64{}} }
func (p *pirStore) put(qid string, us uint64) {
	p.mu.Lock()
	p.m[qid] = us
	p.mu.Unlock()
}
func (p *pirStore) get(qid string) uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.m[qid]
}

func buildAndWritePIRPhase1(party int, msg *QueryMsg, p1alice, p1bob string) {
	tables := getTables(msg.Seed, msg.L, msg.D, msg.S)
	Q := msg.P * msg.L
	if len(msg.DPFKeys) != Q {
		panic(fmt.Sprintf("DPFKeys=%d expected %d", len(msg.DPFKeys), Q))
	}
	if len(msg.TableOf) != Q {
		panic(fmt.Sprintf("TableOf=%d expected %d", len(msg.TableOf), Q))
	}

	t0 := time.Now()
	shares := make([]*pir.AnswerShare, Q)
	for qi := 0; qi < Q; qi++ {
		t := msg.TableOf[qi]
		eval := pir.DPFEvalFull8(msg.DPFKeys[qi], msg.D)
		shares[qi] = pir.Aggregate(eval, &tables[t], msg.D, msg.S)
	}
	pirTimeUs.put(msg.QueryID, uint64(time.Since(t0).Microseconds()))
	vprintf("[party%d] PIR aggregation: %d queries in %v\n", party, Q, time.Since(t0))

	if party == 1 {
		bits := pir.BuildPhase1Alice(shares, msg.KShares, msg.StateShare,
			msg.OutMaskIds, msg.OutMaskFreqs, msg.AliceHashMask, msg.AliceStateMask)
		writeBitsFile(p1alice, bits)
	} else {
		bits := pir.BuildPhase1Bob(shares, msg.KShares, msg.StateShare)
		writeBitsFile(p1bob, bits)
	}
}

func runGC(runner string, party, port int, peer, circuit, aIn, bIn, outFile, barBase string) (offlineUs, onlineUs uint64) {
	partyName := "alice"
	if party == 2 {
		partyName = "bob"
	}

	cmd := exec.Command(runner,
		strconv.Itoa(party),
		strconv.Itoa(port),
		circuit,
		aIn, bIn, outFile,
		barBase,
		peer,
	)
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		panic(fmt.Sprintf("GC start error: %v", err))
	}

	go func() {
		readyFile := barBase + "." + partyName + ".ready"
		goFile := barBase + ".go"
		for {
			if _, err := os.Stat(readyFile); err == nil {
				os.WriteFile(goFile, []byte("1\n"), 0600)
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()

	err := cmd.Wait()
	if err != nil {
		fmt.Fprintf(os.Stderr, "GC exited with error: %v\n%s", err, stderrBuf.String())
		return 0, 0
	}
	if verbose {
		os.Stderr.Write(stderrBuf.Bytes())
	}
	return parseRunnerTimings(stderrBuf.String())
}

func parseRunnerTimings(s string) (offlineUs, onlineUs uint64) {
	for _, line := range strings.Split(s, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[len(fields)-1] != "us" {
			continue
		}
		val, err := strconv.ParseFloat(fields[len(fields)-2], 64)
		if err != nil {
			continue
		}
		switch {
		case strings.HasPrefix(line, "offline total:"):
			offlineUs = uint64(val)
		case strings.HasPrefix(line, "online:"):
			onlineUs = uint64(val)
		}
	}
	return
}

func writeBitsFile(path string, bits []byte) {
	f, err := os.Create(path)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	for i, b := range bits {
		if i > 0 {
			w.WriteByte(' ')
		}
		if b != 0 {
			w.WriteByte('1')
		} else {
			w.WriteByte('0')
		}
	}
	w.WriteByte('\n')
	w.Flush()
}

func readBitsFile(path string) []byte {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	parts := strings.Fields(string(data))
	bits := make([]byte, len(parts))
	for i, p := range parts {
		if p == "1" {
			bits[i] = 1
		}
	}
	return bits
}

func readTextFile(path string) string {
	data, _ := os.ReadFile(path)
	return strings.TrimSpace(string(data))
}
