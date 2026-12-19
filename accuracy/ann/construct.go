package ann

import (
	"math"
	"runtime"
	"sort"
	"sync"

	"github.com/gonum/stat/distuv"
	"github.com/sachaservan/vec"
	"lsh-accuracy/hash"
)

func GetNormalSequence(mean, stddev float64, numTables int) []float64 {
	n := distuv.Normal{Mu: mean, Sigma: stddev}
	radii := make([]float64, 0)
	for i := 0; i < numTables; i++ {
		q := n.Quantile(float64(i+1) / float64(numTables+1))
		for q <= 0 {
			q = n.Rand()
		}
		radii = append(radii, q)
	}
	sort.Float64s(radii)
	return radii
}

func GetNormalSequence2(mean, stddev float64, numTables int) []float64 {
	n := distuv.Normal{Mu: mean, Sigma: stddev}
	radii := make([]float64, 0)
	for i := 0; i < numTables; i++ {
		q := n.Quantile((float64(i) + 0.5) / float64(numTables))
		for q <= 0 {
			q = n.Rand()
		}
		radii = append(radii, q)
	}
	sort.Float64s(radii)
	return radii
}

func GetGeometricSequence(min, max float64, numTables int) []float64 {
	r := max / min
	radii := make([]float64, 0)
	for i := 0; i < numTables; i++ {
		radii = append(radii, min*math.Pow(r, float64(i)/float64(numTables-1)))
	}
	return radii
}

func GetNormalSequence3(min, max float64, numTables int) ([]float64, float64, float64) {
	n := distuv.UnitNormal
	standardQuantiles := make([]float64, numTables)
	for i := range standardQuantiles {
		standardQuantiles[i] = n.Quantile(float64(i+1) / float64(numTables+1))
	}
	if numTables == 1 {
		avg := (min + max) / 2
		return []float64{avg}, avg, 0
	}
	a := (max - min) / (standardQuantiles[numTables-1] - standardQuantiles[0])
	b := min - a*standardQuantiles[0]

	n2 := distuv.Normal{Mu: b, Sigma: a}
	for i := range standardQuantiles {
		standardQuantiles[i] = a*standardQuantiles[i] + b
		if standardQuantiles[i] <= 0 {
			standardQuantiles[i] = n2.Rand()
		}
	}
	sort.Float64s(standardQuantiles)
	return standardQuantiles, b, a
}

type HashTable struct {
	table  int
	mask   uint64
	hashes map[uint64][]uint32
	mu     sync.Mutex
}

func NewHashTable(table int, numBits uint64) *HashTable {
	mask := (uint64(1) << numBits) - uint64(1)
	return &HashTable{table: table, hashes: make(map[uint64][]uint32), mask: mask}
}

func (t *HashTable) AddAll(h hash.Hash, data []*vec.Vec) {
	numThreads := runtime.NumCPU()
	sections := hash.Spans(len(data), numThreads)
	errs := make(chan error)
	for i := 0; i < numThreads; i++ {
		go func(i int) {
			myHashes := make(map[uint64][]uint32)
			for row := sections[i][0]; row < sections[i][1]; row++ {
				v := data[row]
				h := h.Hash(v)
				h = h & t.mask
				cur := myHashes[h]
				myHashes[h] = append(cur, uint32(row))
			}
			t.mu.Lock()
			t.merge(myHashes)
			t.mu.Unlock()
			errs <- nil
		}(i)
	}
	for i := 0; i < numThreads; i++ {
		<-errs
	}
}

func (t *HashTable) merge(other map[uint64][]uint32) {
	for k, v := range other {
		cur := t.hashes[k]
		if len(cur) > 0 {
			t.hashes[k] = append(t.hashes[k], v...)
		} else {
			t.hashes[k] = v
		}
	}
}

func (t *HashTable) Len() int {
	return len(t.hashes)
}

func (t *HashTable) Get(h uint64) []uint32 {
	h = h & t.mask
	return t.hashes[h]
}

func (t *HashTable) Add(h uint64, item uint32) {
	h = h & t.mask
	t.mu.Lock()
	defer t.mu.Unlock()
	t.hashes[h] = append(t.hashes[h], item)
}

func (t *HashTable) AllBuckets() map[uint64][]uint32 {
	return t.hashes
}
