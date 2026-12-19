package pir

const (
	ModePIR   = "pir"
	ModeNoPIR = "nopir"
)

type BucketShare struct {
	DataShare  []byte
	ProofShare []byte
	DirShare   []bool
}

type QueryMsg struct {
	Mode    string
	Party   int
	P, L, S, K, D int
	BS      int
	QueryID string

	TableOf  []int
	HashOf   []uint64
	Shares   []BucketShare
	IdxShare []uint32
	RShare   [16]byte

	Seed       int64
	DPFKeys    [][]byte
	KShares    [][16]byte
	StateShare [16]byte

	OutMaskIds      []uint32
	OutMaskFreqs    []byte
	AliceHashMask   [32]byte
	AliceTagMask    [32]byte
	AliceStateMask  [16]byte
	OutMaskTopkIds  []uint32
	OutMaskTopkHash [32]byte

	AliceBitsPhase1 []byte
	BobBitsPhase1   []byte

	AliceBitsPhase2 []byte
}

type ReadyMsg struct{ OK bool }
type GoMsg struct{ Go bool }

type ResultMsg struct {
	Phase1Out string
	Phase2Out string
	OutMaskIds      []uint32
	OutMaskFreqs    []byte
	AliceHashMask   [32]byte
	AliceTagMask    [32]byte
	AliceStateMask  [16]byte
	OutMaskTopkIds  []uint32
	OutMaskTopkHash [32]byte

	PIRTimeUs       uint64
	Phase1OfflineUs uint64
	Phase1OnlineUs  uint64
	Phase2OfflineUs uint64
	Phase2OnlineUs  uint64
}
