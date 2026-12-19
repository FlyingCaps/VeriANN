package hash

import (
	"fmt"
	"math/rand"

	"github.com/sachaservan/vec"
)

type MultiLatticeHash struct {
	Hashes      []*LatticeHash
	Permutation []int
	Spans       [][2]int
	UHash       *UniversalHash
}

func NewMultiLatticeHash(dim, copies int, width, max float64) *MultiLatticeHash {
	m := &MultiLatticeHash{}
	m.Permutation = rand.Perm(dim)
	m.Hashes = make([]*LatticeHash, copies)
	m.Spans = Spans(dim, copies)
	for i := 0; i < copies; i++ {
		m.Hashes[i] = NewLatticeHash(m.Spans[i][1]-m.Spans[i][0], width, max)
	}
	m.UHash = NewUniversalHash(copies * 24)
	return m
}

func Spans(total int, numSpans int) [][2]int {
	Spans := make([][2]int, numSpans)
	start := 0
	skip := total / numSpans
	extra := total % numSpans
	for i := range Spans {
		end := start + skip
		if extra > 0 {
			end++
			extra--
		}
		Spans[i] = [2]int{start, end}
		start = end
	}
	return Spans
}

func (m *MultiLatticeHash) Hash(v *vec.Vec) uint64 {
	h, _ := m.HashWithDist(v)
	return m.UHash.Hash(h)
}

func (m *MultiLatticeHash) HashWithDist(v *vec.Vec) (*vec.Vec, float64) {
	permuted := make([]float64, v.Size())
	for i := range permuted {
		permuted[i] = v.Coord(m.Permutation[i])
	}
	totalDist := 0.0
	totalHash := make([]float64, 0)
	for i := range m.Hashes {
		hash, dist := m.Hashes[i].HashWithDist(vec.NewVec(permuted[m.Spans[i][0]:m.Spans[i][1]]))
		totalHash = append(totalHash, hash.Coords...)
		totalDist += dist
	}
	return vec.NewVec(totalHash), totalDist
}

func (m *MultiLatticeHash) MultiProbeHashWithDist(v *vec.Vec, probes int) ([]*vec.Vec, []float64) {
	permuted := make([]float64, v.Size())
	for i := range permuted {
		permuted[i] = v.Coord(m.Permutation[i])
	}
	hashes := make([][]*vec.Vec, len(m.Hashes))
	sources := make([][]*Element, len(m.Hashes))
	for i := range m.Hashes {
		var distances []float64
		hashes[i], distances = m.Hashes[i].MultiProbeHashWithDist(vec.NewVec(permuted[m.Spans[i][0]:m.Spans[i][1]]), probes)
		sources[i] = make([]*Element, len(distances))

		for j, d := range distances {
			sources[i][j] = &Element{coords: []int{j}, distance: d}
		}
	}
	d := NewDistanceSearchQueue(probes, sources)
	c := d.Search()
	output := make([]*vec.Vec, probes)
	distances := make([]float64, probes)
	for k, e := range c {
		hash := make([]float64, 0)
		for j := range e.coords {
			hash = append(hash, hashes[j][e.coords[j]].Coords...)
		}
		distances[k] = e.distance
		output[k] = vec.NewVec(hash)
	}
	return output, distances
}

func (m *MultiLatticeHash) MultiHash(v *vec.Vec, probes int) []uint64 {

	vs, _ := m.MultiProbeHashWithDist(v, probes)

	hashes := make([]uint64, probes)
	for i := 0; i < len(vs); i++ {
		hashes[i] = m.UHash.Hash(vs[i])
	}

	return hashes
}

func (m *MultiLatticeHash) MultiHashStatic(v *vec.Vec, probes int) []uint64 {
	permuted := make([]float64, v.Size())
	for i := range permuted {
		permuted[i] = v.Coord(m.Permutation[i])
	}
	coords := make([]*vec.Vec, len(m.Hashes))

	for i := range m.Hashes {
		coords[i], _ = m.Hashes[i].HashWithoutOff(vec.NewVec(permuted[m.Spans[i][0]:m.Spans[i][1]]))
	}

	latticeHashes := make([][]*vec.Vec, len(m.Hashes))
	sources := make([][]*Element, len(m.Hashes))
	for i := range m.Hashes {
		var distances []float64
		latticeHashes[i], distances = m.Hashes[i].MultiProbeHashWithoutProj(coords[i], probes)
		sources[i] = make([]*Element, len(distances))

		for j, d := range distances {
			sources[i][j] = &Element{coords: []int{j}, distance: d}
		}
	}

	target := make([]*vec.Vec, len(m.Hashes))
	for i := range m.Hashes {
		target[i], _ = m.Hashes[i].HashWithDist(vec.NewVec(permuted[m.Spans[i][0]:m.Spans[i][1]]))
	}

	targetHash := make([]float64, 0)
	for i := range target {
		targetHash = append(targetHash, target[i].Coords...)
	}
	targetVec := vec.NewVec(targetHash)
	targetHashValue := m.UHash.Hash(targetVec)

	d := NewDistanceSearchQueue(probes, sources)
	c := d.Search()
	output := make([]*vec.Vec, probes)
	for k, e := range c {
		hash := make([]float64, 0)
		for j := range e.coords {
			hash = append(hash, latticeHashes[j][e.coords[j]].Coords...)
		}
		output[k] = vec.NewVec(hash)
	}

	finalHashes := make([]uint64, probes)
	for i := 0; i < len(output); i++ {
		finalHashes[i] = m.UHash.Hash(output[i])
	}

	found := false
	for _, h := range finalHashes {
		if h == targetHashValue {
			found = true
			break
		}
	}
	if !found {
		panic(fmt.Sprintf("Target hash %d not found in output hashes (probes=%d)", targetHashValue, probes))
	}

	return finalHashes
}
