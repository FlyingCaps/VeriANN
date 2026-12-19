package main

import (
	"bufio"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/alexflint/go-arg"
	"github.com/sachaservan/vec"
	"lsh-accuracy/ann"
	"lsh-accuracy/hash"
	"lsh-accuracy/hnswlib"
)

type ThreadRes struct {
	hits     int
	total    int
	returned int
}

var (
	statProbes    int64
	statEmpty     int64
	statOverfull  int64
	statRealIDs   int64
	statPadded    int64
	statQueries   int64
	statCandidate int64
)

func sqDist(a *vec.Vec, b *vec.Vec) float64 {
	var acc float64
	n := a.Size()
	for i := 0; i < n; i++ {
		d := a.Coord(i) - b.Coord(i)
		acc += d * d
	}
	return acc
}

type Item struct {
	Key  uint32
	Freq int
}

func main() {
	var args struct {
		Dataset               string  `default:"../datasets/sift"`
		Samples               int     `default:"10000"`
		Tables                int     `default:"10"`
		Probes                string  `default:"1"`
		K                     string  `default:"10"`
		Lattice               int     `default:"2"`
		ApproximationFactor   float64 `default:"2"`
		SequenceType          string  `default:"normal2"`
		Mode                  string  `default:"test"`
		HashSize              uint64  `default:"64"`
		MaxCoordinateValue    int     `default:"1000"`
		ProjectionWidthMean   float64 `default:"887.7"`
		ProjectionWidthStddev float64 `default:"244.9"`
		MinDistance           float64 `default:"0.01"`
		MaxDistance           float64 `default:"1500"`
		Seed                  int64   `default:"99"`
		BucketSize            string  `default:"64"`
		IndexDir              string  `default:".veriann-cache"`
		HnswPath              string  `default:""`
		HnswSpace             string  `default:"cosine"`
		HnswEf                int     `default:"50"`

		Aggregation string `default:"legacy"`

		Metric string `default:"recall"`
	}
	arg.MustParse(&args)

	data, testData, neighborIdxs, err := ann.ReadDataset(args.Dataset)
	if err != nil {
		panic(err)
	}
	path := strings.Split(args.Dataset, "/")
	datasetName := path[len(path)-1]

	numTables := args.Tables
	inputDim := data[0].Size()

	var radii []float64
	switch args.SequenceType {
	case "normal":
		radii = ann.GetNormalSequence(args.ProjectionWidthMean, args.ProjectionWidthStddev, numTables)
	case "normal2":
		radii = ann.GetNormalSequence2(args.ProjectionWidthMean, args.ProjectionWidthStddev, numTables)
	case "normal3":
		radii, args.ProjectionWidthMean, args.ProjectionWidthStddev = ann.GetNormalSequence3(args.MinDistance, args.MaxDistance, numTables)
	case "geometric":
		radii = ann.GetGeometricSequence(args.MinDistance, args.MaxDistance, numTables)
	default:
		panic("unknown sequence type: " + args.SequenceType)
	}

	var testIndexes, testAnswers []int
	switch args.Mode {
	case "train":
		testIndexes, testAnswers, err = ReadTrainingTestData(datasetName, args.Samples)
		if err != nil {
			panic(err)
		}
		testData = nil
	case "test":
		testAnswers = make([]int, len(neighborIdxs))
		for i := range testAnswers {
			testAnswers[i] = neighborIdxs[i][0]
		}
	default:
		panic("unknown mode: " + args.Mode)
	}
	_ = testAnswers

	rand.Seed(args.Seed)
	tables := make([]*ann.HashTable, numTables)
	hashes := make([]hash.Hash, numTables)

	tablePath0 := fmt.Sprintf("%s/lsh_table_0.gob", args.IndexDir)
	if _, err := os.Stat(tablePath0); err == nil {
		for i := 0; i < numTables; i++ {
			hashes[i] = hash.NewMultiLatticeHash(inputDim, args.Lattice, radii[i], float64(args.MaxCoordinateValue))
			tablePath := fmt.Sprintf("%s/lsh_table_%d.gob", args.IndexDir, i)
			f, err := os.Open(tablePath)
			if err != nil {
				panic(fmt.Sprintf("table %d not found: %v", i, err))
			}
			var buckets map[uint64][]uint32
			if err := gob.NewDecoder(f).Decode(&buckets); err != nil {
				panic(err)
			}
			f.Close()
			tables[i] = ann.NewHashTable(i, args.HashSize)
			for h, items := range buckets {
				for _, item := range items {
					tables[i].Add(h, item)
				}
			}
		}
	} else {
		for i := 0; i < numTables; i++ {
			hashes[i] = hash.NewMultiLatticeHash(inputDim, args.Lattice, radii[i], float64(args.MaxCoordinateValue))
			tables[i] = ann.NewHashTable(i, args.HashSize)
			tables[i].AddAll(hashes[i], data)
		}
	}

	hnswSpace := hnswlib.SpaceCosine
	switch strings.ToLower(args.HnswSpace) {
	case "l2", "euclidean":
		hnswSpace = hnswlib.SpaceL2
	case "cosine", "":
		hnswSpace = hnswlib.SpaceCosine
	default:
		panic("unknown --hnswspace: " + args.HnswSpace + " (want l2 or cosine)")
	}
	fmt.Printf("hnsw padding space: %s\n", args.HnswSpace)

	hnswPath := args.HnswPath
	if hnswPath == "" {
		hnswPath = fmt.Sprintf("%s/hnsw_%s.bin", args.IndexDir, strings.ToLower(args.HnswSpace))
	}
	var hnswIndex *hnswlib.Index
	if _, err := os.Stat(hnswPath); err == nil {
		hnswIndex = hnswlib.Load(hnswPath, inputDim, len(data), hnswSpace)
	} else {
		hnswIndex = hnswlib.New(inputDim, len(data), 16, 200, hnswSpace)
		numWorkers := runtime.NumCPU()
		type hnswJob struct {
			i int
			f []float32
		}
		jobCh := make(chan hnswJob, numWorkers*8)
		var buildWg sync.WaitGroup
		for t := 0; t < numWorkers; t++ {
			buildWg.Add(1)
			go func() {
				defer buildWg.Done()
				for job := range jobCh {
					hnswIndex.Add(job.f, uint32(job.i))
				}
			}()
		}
		for i, v := range data {
			f := make([]float32, len(v.Coords))
			for j, c := range v.Coords {
				f[j] = float32(c)
			}
			jobCh <- hnswJob{i, f}
		}
		close(jobCh)
		buildWg.Wait()
		if err := os.MkdirAll(args.IndexDir, 0700); err == nil {
			hnswIndex.Save(hnswPath)
		}
	}
	hnswIndex.SetEf(args.HnswEf)
	defer hnswIndex.Free()

	probeValues := parseIntList(args.Probes)
	kValues := parseIntList(args.K)
	bsValues := parseIntList(args.BucketSize)
	if len(probeValues) == 0 {
		probeValues = []int{1}
	}
	if len(kValues) == 0 {
		kValues = []int{10}
	}
	if len(bsValues) == 0 {
		bsValues = []int{64}
	}

	maxProbes := probeValues[0]
	for _, p := range probeValues {
		if p > maxProbes {
			maxProbes = p
		}
	}

	numQueries := len(neighborIdxs)
	numThreads := runtime.NumCPU()
	done := make(chan bool)
	sections := hash.Spans(numQueries, numThreads)

	probeCache := make([][][]uint64, numQueries)
	for i := range probeCache {
		probeCache[i] = make([][]uint64, numTables)
	}

	for _, numProbes := range probeValues {
		for _, k := range kValues {
			for _, bs := range bsValues {
				results := make([]ThreadRes, numThreads)
				for i := 0; i < numThreads; i++ {
					go func(i int) {
						rng := rand.New(rand.NewSource(args.Seed + int64(i)))
						thr := &results[i]
						for row := sections[i][0]; row < sections[i][1]; row++ {
							var query *vec.Vec
							var queryIndex int
							switch args.Mode {
							case "train":
								queryIndex = testIndexes[row]
								query = data[queryIndex]
							case "test":
								query = testData[row]
								queryIndex = -1
							}

							collisions := SimulateQuery(
								tables, hashes, probeCache[row],
								query, queryIndex,
								numProbes, maxProbes, k, bs,
								data, hnswIndex, rng, args.Aggregation,
							)

							numReturned := len(collisions)
							if numReturned > k {
								numReturned = k
							}

							if args.Metric == "cann" {

								nnDist := sqDist(query, data[neighborIdxs[row][0]])
								thresh := args.ApproximationFactor * args.ApproximationFactor * nnDist
								for j := 0; j < numReturned; j++ {
									if sqDist(query, data[collisions[j]]) <= thresh {
										thr.hits++
									}
								}

								thr.returned += numReturned
								thr.total += k
							} else {

								trueSet := make(map[uint32]struct{})
								numTrue := k
								if len(neighborIdxs[row]) < k {
									numTrue = len(neighborIdxs[row])
								}
								for j := 0; j < numTrue; j++ {
									trueSet[uint32(neighborIdxs[row][j])] = struct{}{}
								}
								for j := 0; j < numReturned; j++ {
									if _, ok := trueSet[collisions[j]]; ok {
										thr.hits++
									}
								}
								thr.total += numTrue
							}
						}
						done <- true
					}(i)
				}
				for i := 0; i < numThreads; i++ {
					<-done
				}

				totalHits, totalRef, totalRet := 0, 0, 0
				for i := 0; i < numThreads; i++ {
					totalHits += results[i].hits
					totalRef += results[i].total
					totalRet += results[i].returned
				}
				recall := 0.0
				if totalRef > 0 {
					recall = float64(totalHits) / float64(totalRef)
				}
				if args.Metric == "cann" {
					perRet := 0.0
					if totalRet > 0 {
						perRet = float64(totalHits) / float64(totalRet)
					}
					fmt.Printf("c-ANN(c=%.3g) l=%d p=%d s=%d k=%d agg=%s: %.4f  (k-denom %.4f, avg-returned %.2f)\n",
						args.ApproximationFactor, numTables, numProbes, bs, k,
						args.Aggregation, perRet, recall, float64(totalRet)/float64(numQueries))
				} else {
					fmt.Printf("recall@%d l=%d p=%d s=%d agg=%s: %.4f (%d/%d)\n",
						k, numTables, numProbes, bs, args.Aggregation, recall, totalHits, totalRef)
				}
				if pr := atomic.LoadInt64(&statProbes); pr > 0 {
					fmt.Printf("  probe census: %.2f real ids/bucket | empty %.1f%% (contribute nothing) | "+
						"overfull %.1f%% (randomly cut to %d) | padded %.2f ids/bucket\n",
						float64(atomic.LoadInt64(&statRealIDs))/float64(pr),
						100*float64(atomic.LoadInt64(&statEmpty))/float64(pr),
						100*float64(atomic.LoadInt64(&statOverfull))/float64(pr),
						bs,
						float64(atomic.LoadInt64(&statPadded))/float64(pr))
				}
				atomic.StoreInt64(&statProbes, 0)
				atomic.StoreInt64(&statEmpty, 0)
				atomic.StoreInt64(&statOverfull, 0)
				atomic.StoreInt64(&statRealIDs, 0)
				atomic.StoreInt64(&statPadded, 0)
			}
		}
	}
}

func SimulateQuery(
	tables []*ann.HashTable,
	hashes []hash.Hash,
	cache [][]uint64,
	query *vec.Vec,
	queryId int,
	probes, maxProbes, k, bucketSize int,
	data []*vec.Vec,
	hnswIndex *hnswlib.Index,
	rng *rand.Rand,
	aggregation string,
) []uint32 {
	maxCandidates := probes * bucketSize
	numTables := len(tables)
	buckets := make([][]Item, numTables)
	alg1 := aggregation == "alg1"

	exactFreq := make(map[uint32]int)

	for i := range tables {
		if cache[i] == nil {
			cache[i] = hashes[i].MultiHash(query, maxProbes)
		}
		hashValues := cache[i][:probes]

		var bucket []Item
		bucketSeen := make(map[uint32]struct{})

		for _, h := range hashValues {
			collisions := tables[i].Get(h)

			filtered := make([]uint32, 0, len(collisions))
			for _, id := range collisions {
				if id != uint32(queryId) {
					filtered = append(filtered, id)
				}
			}

			atomic.AddInt64(&statProbes, 1)
			atomic.AddInt64(&statRealIDs, int64(len(filtered)))
			if len(filtered) == 0 {
				atomic.AddInt64(&statEmpty, 1)
			} else if len(filtered) > bucketSize {
				atomic.AddInt64(&statOverfull, 1)
			} else {
				atomic.AddInt64(&statPadded, int64(bucketSize-len(filtered)))
			}

			if len(filtered) > bucketSize {
				perm := rng.Perm(len(filtered))
				sampled := make([]uint32, bucketSize)
				for j := 0; j < bucketSize; j++ {
					sampled[j] = filtered[perm[j]]
				}
				filtered = sampled
			} else if len(filtered) > 0 && len(filtered) < bucketSize {
				need := bucketSize - len(filtered)
				dim := data[0].Size()

				centCoords := make([]float64, dim)
				for _, id := range filtered {
					for d := 0; d < dim; d++ {
						centCoords[d] += data[id].Coords[d]
					}
				}
				inv := 1.0 / float64(len(filtered))
				for d := range centCoords {
					centCoords[d] *= inv
				}
				centF32 := vecToFloat32(vec.NewVec(centCoords))

				excluded := make(map[uint32]struct{}, len(filtered)+1)
				if queryId >= 0 {
					excluded[uint32(queryId)] = struct{}{}
				}
				for _, id := range filtered {
					excluded[id] = struct{}{}
				}

				labels, _ := hnswIndex.Search(centF32, need+len(excluded))
				added := 0
				for _, lbl := range labels {
					if added >= need {
						break
					}
					if _, skip := excluded[lbl]; skip {
						continue
					}
					filtered = append(filtered, lbl)
					added++
				}
			}

			if alg1 {

				for _, id := range filtered {
					exactFreq[id]++
				}
				continue
			}
			for _, id := range filtered {
				if _, seen := bucketSeen[id]; seen {
					continue
				}
				bucketSeen[id] = struct{}{}
				bucket = append(bucket, Item{Key: id, Freq: 1})
			}
		}
		buckets[i] = bucket
	}

	atomic.AddInt64(&statQueries, 1)
	if alg1 {
		atomic.AddInt64(&statCandidate, int64(len(exactFreq)))

		cand := make([]Item, 0, len(exactFreq))
		for id, f := range exactFreq {
			cand = append(cand, Item{Key: id, Freq: f})
		}
		sort.Slice(cand, func(i, j int) bool {
			if cand[i].Freq != cand[j].Freq {
				return cand[i].Freq > cand[j].Freq
			}
			return cand[i].Key < cand[j].Key
		})
		n := k
		if len(cand) < k {
			n = len(cand)
		}
		ids := make([]uint32, n)
		for i := 0; i < n; i++ {
			ids[i] = cand[i].Key
		}
		return ids
	}

	merged := MergeAll(buckets, maxCandidates)

	for i := 0; i < len(merged)-1; i++ {
		for j := i + 1; j < len(merged); j++ {
			if merged[i].Freq < merged[j].Freq {
				merged[i], merged[j] = merged[j], merged[i]
			}
		}
	}

	validCount := 0
	for _, it := range merged {
		if it.Freq > 0 {
			validCount++
		} else {
			break
		}
	}
	if validCount == 0 {
		return []uint32{}
	}

	resultCount := k
	if validCount < k {
		resultCount = validCount
	}
	ids := make([]uint32, resultCount)
	for i := 0; i < resultCount; i++ {
		ids[i] = merged[i].Key
	}
	return ids
}

func mergeNode(left, right []Item, l int) []Item {
	if l <= 0 {
		return nil
	}
	base := make([]Item, 0, l)
	pos := make(map[uint32]int, len(left))
	for _, it := range left {
		if it.Freq <= 0 {
			continue
		}
		if idx, ok := pos[it.Key]; ok {
			base[idx].Freq += it.Freq
		} else if len(base) < l {
			pos[it.Key] = len(base)
			base = append(base, it)
		}
	}

	rightAgg := make(map[uint32]int, len(right))
	for _, it := range right {
		if it.Freq > 0 {
			rightAgg[it.Key] += it.Freq
		}
	}

	pending := make([]Item, 0, 2*l)
	seenPending := make(map[uint32]struct{}, 2*l)
	for k, f := range rightAgg {
		if f <= 0 {
			continue
		}
		if idx, ok := pos[k]; ok {
			base[idx].Freq += f
			continue
		}
		if len(base) < l {
			pos[k] = len(base)
			base = append(base, Item{Key: k, Freq: f})
		} else if len(pending) < 2*l {
			if _, dup := seenPending[k]; !dup {
				pending = append(pending, Item{Key: k, Freq: f})
				seenPending[k] = struct{}{}
			}
		}
	}

	for _, p := range pending {
		minIdx, minFreq := 0, base[0].Freq
		for i := 1; i < len(base); i++ {
			if base[i].Freq < minFreq {
				minIdx, minFreq = i, base[i].Freq
			}
		}
		if p.Freq > minFreq {
			delete(pos, base[minIdx].Key)
			base[minIdx] = p
			pos[p.Key] = minIdx
		}
	}
	if len(base) > l {
		base = base[:l]
	}
	return base
}

func MergeAll(buckets [][]Item, l int) []Item {
	if len(buckets) == 0 || l <= 0 {
		return nil
	}
	for i := range buckets {
		for j := range buckets[i] {
			if buckets[i][j].Freq <= 0 {
				buckets[i][j].Freq = 1
			}
		}
	}
	cur := buckets
	for len(cur) > 1 {
		next := make([][]Item, 0, (len(cur)+1)/2)
		for i := 0; i < len(cur); i += 2 {
			if i+1 < len(cur) {
				next = append(next, mergeNode(cur[i], cur[i+1], l))
			} else {
				keep := cur[i]
				if len(keep) > l {
					keep = keep[:l]
				}
				next = append(next, keep)
			}
		}
		cur = next
	}
	return cur[0]
}

func vecToFloat32(v *vec.Vec) []float32 {
	f := make([]float32, len(v.Coords))
	for i, c := range v.Coords {
		f[i] = float32(c)
	}
	return f
}

func ReadTrainingTestData(datasetName string, numTests int) ([]int, []int, error) {
	f, err := os.Open("../meanAndStd/" + datasetName + ".txt")
	if err != nil {
		return nil, nil, err
	}
	testIndexes := make([]int, numTests)
	testAnswers := make([]int, numTests)
	r := bufio.NewReader(f)
	for i := 0; i < numTests; i++ {
		s, err := r.ReadString('\n')
		if err != nil && err != io.EOF {
			panic(err)
		}
		parts := strings.Split(s, ":")
		if len(parts) != 2 {
			i--
			continue
		}
		var e error
		testIndexes[i], e = strconv.Atoi(strings.TrimSpace(parts[0]))
		if e != nil {
			panic(e)
		}
		testAnswers[i], e = strconv.Atoi(strings.TrimSpace(parts[1]))
		if e != nil {
			panic(e)
		}
		if err == io.EOF && i != numTests-1 {
			return testIndexes, testAnswers, errors.New("data ended early")
		}
	}
	return testIndexes, testAnswers, nil
}

func parseIntList(s string) []int {
	parts := strings.Split(s, ",")
	result := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err == nil {
			result = append(result, n)
		}
	}
	return result
}
