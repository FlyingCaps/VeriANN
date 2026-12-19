package main

import (
	"encoding/gob"
	"fmt"
	"math/rand"
	"os"
	"runtime"
	"sync"

	"github.com/alexflint/go-arg"
	"github.com/sachaservan/vec"
	"lsh-accuracy/ann"
	"lsh-accuracy/hash"
	"lsh-accuracy/hnswlib"
)

func main() {
	var args struct {
		Dataset               string  `arg:"--dataset"                 default:"../../datasets/sift"`
		Tables                int     `arg:"--tables"                  default:"10"`
		Lattice               int     `arg:"--lattice"                 default:"2"`
		SequenceType          string  `arg:"--sequence-type"           default:"normal2"`
		HashSize              uint64  `arg:"--hash-size"               default:"17"`
		MaxCoordinateValue    int     `arg:"--max-coordinate-value"    default:"1000"`
		ProjectionWidthMean   float64 `arg:"--projection-width-mean"   default:"887.7"`
		ProjectionWidthStddev float64 `arg:"--projection-width-stddev" default:"244.9"`
		MinDistance           float64 `arg:"--min-distance"            default:"0.01"`
		MaxDistance           float64 `arg:"--max-distance"            default:"1500"`
		Seed                  int64   `arg:"--seed"                    default:"99"`
		BucketSize            int     `arg:"--bucket-size"             default:"64"`
		IndexDir              string  `arg:"--index-dir"               default:".veriann-cache"`
		HnswSpace             string  `arg:"--hnsw-space"              default:"cosine"`
		HnswM                 int     `arg:"--hnsw-m"                  default:"16"`
		HnswEfConstruction    int     `arg:"--hnsw-ef-construction"    default:"200"`
		HnswEfSearch          int     `arg:"--hnsw-ef-search"          default:"200"`
	}
	arg.MustParse(&args)

	if args.HashSize > 24 {
		panic(fmt.Sprintf("HashSize=%d would produce 2^%d = %d buckets per table — too large; use <= 24",
			args.HashSize, args.HashSize, uint64(1)<<args.HashSize))
	}

	totalSlots := uint64(1) << args.HashSize
	fmt.Printf("HashSize=%d → %d bucket slots per table\n", args.HashSize, totalSlots)

	data, _, _, err := ann.ReadDataset(args.Dataset)
	if err != nil {
		panic(err)
	}
	inputDim := data[0].Size()
	fmt.Printf("Dataset: %d vectors, dim=%d\n", len(data), inputDim)

	if err := os.MkdirAll(args.IndexDir, 0700); err != nil {
		panic(err)
	}

	numTables := args.Tables
	var radii []float64
	switch args.SequenceType {
	case "normal":
		radii = ann.GetNormalSequence(args.ProjectionWidthMean, args.ProjectionWidthStddev, numTables)
	case "normal2":
		radii = ann.GetNormalSequence2(args.ProjectionWidthMean, args.ProjectionWidthStddev, numTables)
	case "normal3":
		radii, args.ProjectionWidthMean, args.ProjectionWidthStddev =
			ann.GetNormalSequence3(args.MinDistance, args.MaxDistance, numTables)
	case "geometric":
		radii = ann.GetGeometricSequence(args.MinDistance, args.MaxDistance, numTables)
	default:
		panic("unknown sequence type: " + args.SequenceType)
	}

	space := hnswlib.SpaceCosine
	if args.HnswSpace == "l2" {
		space = hnswlib.SpaceL2
	}
	hnswPath := fmt.Sprintf("%s/hnsw.bin", args.IndexDir)
	var hnswIndex *hnswlib.Index
	if _, err := os.Stat(hnswPath); err == nil {
		fmt.Println("Loading HNSW index from", hnswPath)
		hnswIndex = hnswlib.Load(hnswPath, inputDim, len(data), space)
	} else {
		fmt.Println("Building HNSW index...")
		hnswIndex = hnswlib.New(inputDim, len(data), args.HnswM, args.HnswEfConstruction, space)
		numWorkers := runtime.NumCPU()
		type job struct {
			i int
			f []float32
		}
		jobCh := make(chan job, numWorkers*8)
		var wg sync.WaitGroup
		for t := 0; t < numWorkers; t++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := range jobCh {
					hnswIndex.Add(j.f, uint32(j.i))
				}
			}()
		}
		for i, v := range data {
			f := make([]float32, len(v.Coords))
			for d, c := range v.Coords {
				f[d] = float32(c)
			}
			jobCh <- job{i, f}
		}
		close(jobCh)
		wg.Wait()
		hnswIndex.Save(hnswPath)
		fmt.Println("HNSW index saved to", hnswPath)
	}
	hnswIndex.SetEf(args.HnswEfSearch)
	defer hnswIndex.Free()

	rng := rand.New(rand.NewSource(args.Seed))
	s := args.BucketSize
	zeros := make([]uint32, s)

	for i := 0; i < numTables; i++ {
		outPath := fmt.Sprintf("%s/padded_table_%d.gob", args.IndexDir, i)
		if _, err := os.Stat(outPath); err == nil {
			fmt.Printf("Table %d: already exists, skipping\n", i)
			continue
		}

		h := hash.NewMultiLatticeHash(inputDim, args.Lattice, radii[i], float64(args.MaxCoordinateValue))
		table := ann.NewHashTable(i, args.HashSize)
		fmt.Printf("Table %d: hashing %d vectors...\n", i, len(data))
		table.AddAll(h, data)

		raw := table.AllBuckets()
		padded := make(map[uint64][]uint32, totalSlots)

		empty, small, exact, large := 0, 0, 0, 0
		for hval := uint64(0); hval < totalSlots; hval++ {
			items := raw[hval]
			switch {
			case len(items) == 0:

				cp := make([]uint32, s)
				copy(cp, zeros)
				padded[hval] = cp
				empty++
			case len(items) > s:
				padded[hval] = sampleN(items, s, rng)
				large++
			case len(items) < s:
				padded[hval] = padWithHnsw(items, s, data, hnswIndex)
				small++
			default:
				cp := make([]uint32, s)
				copy(cp, items)
				padded[hval] = cp
				exact++
			}
		}
		fmt.Printf("Table %d: slots=%d  empty=%d large=%d exact=%d small=%d\n",
			i, totalSlots, empty, large, exact, small)

		f, err := os.Create(outPath)
		if err != nil {
			panic(err)
		}
		if err := gob.NewEncoder(f).Encode(padded); err != nil {
			f.Close()
			panic(err)
		}
		f.Close()
		fmt.Printf("Table %d: saved to %s\n", i, outPath)
	}
	fmt.Println("Done.")
}

func sampleN(src []uint32, n int, rng *rand.Rand) []uint32 {
	perm := rng.Perm(len(src))
	dst := make([]uint32, n)
	for j := 0; j < n; j++ {
		dst[j] = src[perm[j]]
	}
	return dst
}

func padWithHnsw(items []uint32, s int, data []*vec.Vec, hnsw *hnswlib.Index) []uint32 {
	need := s - len(items)
	excluded := make(map[uint32]struct{}, len(items))
	for _, id := range items {
		excluded[id] = struct{}{}
	}

	centF32 := centroid(items, data[0].Size(), data)

	labels, _ := hnsw.Search(centF32, need+len(excluded)+10)

	result := make([]uint32, len(items), s)
	copy(result, items)
	added := 0
	for _, lbl := range labels {
		if added >= need {
			break
		}
		if _, skip := excluded[lbl]; skip {
			continue
		}
		result = append(result, lbl)
		excluded[lbl] = struct{}{}
		added++
	}
	return result
}

func centroid(ids []uint32, dim int, data []*vec.Vec) []float32 {
	coords := make([]float64, dim)
	for _, id := range ids {
		for d := 0; d < dim; d++ {
			coords[d] += data[id].Coords[d]
		}
	}
	inv := 1.0 / float64(len(ids))
	f := make([]float32, dim)
	for d := range coords {
		f[d] = float32(coords[d] * inv)
	}
	return f
}
