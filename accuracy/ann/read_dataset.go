package ann

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/sachaservan/vec"
)

const trainDatasetSuffix = "_train.csv"
const testDatasetSuffix = "_test.csv"
const neighborsDatasetSuffix = "_neighbors.csv"

func binCachePath(csvPath string) string {
	return strings.TrimSuffix(csvPath, ".csv") + ".bin"
}

func loadBin(path string) ([]*vec.Vec, error) {
	fhdr, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	var hdr [2]int64
	if err := binary.Read(fhdr, binary.LittleEndian, &hdr); err != nil {
		fhdr.Close()
		return nil, err
	}
	fhdr.Close()

	nVecs, dim := int(hdr[0]), int(hdr[1])
	headerBytes := int64(16)
	rowBytes := int64(dim * 8)

	data := make([]*vec.Vec, nVecs)
	for i := range data {
		data[i] = vec.NewVec(make([]float64, dim))
	}

	nWorkers := runtime.NumCPU()
	chunkSize := (nVecs + nWorkers - 1) / nWorkers
	errs := make([]error, nWorkers)
	var wg sync.WaitGroup

	for w := 0; w < nWorkers; w++ {
		start := w * chunkSize
		end := start + chunkSize
		if end > nVecs {
			end = nVecs
		}
		if start >= nVecs {
			break
		}
		wg.Add(1)
		go func(workerID, start, end int) {
			defer wg.Done()
			f, err := os.Open(path)
			if err != nil {
				errs[workerID] = err
				return
			}
			defer f.Close()
			if _, err := f.Seek(headerBytes+int64(start)*rowBytes, io.SeekStart); err != nil {
				errs[workerID] = err
				return
			}
			buf := make([]byte, rowBytes)
			for i := start; i < end; i++ {
				if _, err := io.ReadFull(f, buf); err != nil {
					errs[workerID] = err
					return
				}
				for j := 0; j < dim; j++ {
					data[i].Coords[j] = math.Float64frombits(
						binary.LittleEndian.Uint64(buf[j*8:]),
					)
				}
			}
		}(w, start, end)
	}
	wg.Wait()
	for _, e := range errs {
		if e != nil {
			return nil, e
		}
	}
	return data, nil
}

func saveBin(path string, data []*vec.Vec) error {
	if len(data) == 0 {
		return nil
	}
	dim := data[0].Size()
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	w := bufio.NewWriterSize(f, 8<<20)
	hdr := [2]int64{int64(len(data)), int64(dim)}
	if err := binary.Write(w, binary.LittleEndian, hdr); err != nil {
		return err
	}
	buf := make([]byte, dim*8)
	for _, v := range data {
		for i, c := range v.Coords {
			binary.LittleEndian.PutUint64(buf[i*8:], math.Float64bits(c))
		}
		if _, err := w.Write(buf); err != nil {
			return err
		}
	}
	return w.Flush()
}

func NewDatastream(fileName string) ([]*vec.Vec, error) {
	binPath := binCachePath(fileName)
	if _, err := os.Stat(binPath); err == nil {
		fmt.Printf("Loading binary cache: %s\n", binPath)
		return loadBin(binPath)
	}

	file, err := os.Open(fileName)
	if err != nil {
		return nil, err
	}
	data := make([]*vec.Vec, 0)
	reader := bufio.NewReaderSize(file, 4<<20)
	for {
		line, err := reader.ReadString('\n')
		if err != nil && err != io.EOF {
			panic(err)
		}
		if len(line) > 1 {
			tokens := strings.Split(line, ",")
			valuesFloat := make([]float64, len(tokens))
			for j, v := range tokens {
				f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
				if err != nil {
					panic(err)
				}
				valuesFloat[j] = f
			}
			data = append(data, vec.NewVec(valuesFloat))
		}
		if err == io.EOF {
			break
		}
	}
	file.Close()

	fmt.Printf("Saving binary cache: %s\n", binPath)
	if err := saveBin(binPath, data); err != nil {
		fmt.Printf("Warning: failed to save binary cache: %v\n", err)
	}

	return data, nil
}

func ReadDataset(datasetName string) ([]*vec.Vec, []*vec.Vec, [][]int, error) {
	trainData, err := NewDatastream(datasetName + trainDatasetSuffix)
	if err != nil {
		return nil, nil, nil, err
	}

	testData, err := NewDatastream(datasetName + testDatasetSuffix)
	if err != nil {
		return nil, nil, nil, err
	}

	neighborIndices, err := NewDatastream(datasetName + neighborsDatasetSuffix)
	if err != nil {
		return nil, nil, nil, err
	}

	neighborIdxs := make([][]int, len(neighborIndices))
	for i, indexVector := range neighborIndices {
		indexes := make([]int, indexVector.Size())
		for j := range indexes {
			indexes[j] = int(indexVector.Coord(j))
		}
		neighborIdxs[i] = indexes
	}

	return trainData, testData, neighborIdxs, nil
}
