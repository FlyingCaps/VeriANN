package hash

import (
	"math"
	"sort"
	"sync"

	"github.com/sachaservan/vec"
)

var once = sync.Once{}

type LatticeHash struct {
	H     *HashCommon
	Scale float64
}

func NewLatticeHash(dim int, width, max float64) *LatticeHash {

	once.Do(Precompute)

	baseScale := 2 * math.Sqrt2

	jlScale := math.Sqrt(float64(dim) / 24.0)

	H := &LatticeHash{H: NewHashCommon(dim, 24, max, true), Scale: baseScale * jlScale / width}
	return H
}

func (l *LatticeHash) HashWithDist(v *vec.Vec) (*vec.Vec, float64) {

	v = l.H.Project(v)

	v = v.Scale(l.Scale)

	v, dist := LeechLatticeClosestVector(v)

	v, _ = v.Add(l.H.Offsets)

	return v, dist
}

func (l *LatticeHash) HashWithoutOff(v *vec.Vec) (*vec.Vec, float64) {

	v = l.H.Project(v)

	v = v.Scale(l.Scale)

	v, dist := LeechLatticeClosestVector(v)

	return v, dist
}

func (l *LatticeHash) MultiProbeHashWithDist(v *vec.Vec, probes int) ([]*vec.Vec, []float64) {

	v = l.H.Project(v)

	v = v.Scale(l.Scale)
	vs, dists := LeechLatticeClosestVectors(v, probes)

	for i := range vs {
		vs[i], _ = vs[i].Add(l.H.Offsets)
	}

	return vs, dists
}

func (l *LatticeHash) MultiProbeHashWithoutProj(v *vec.Vec, probes int) ([]*vec.Vec, []float64) {

	vs, dists := LeechLatticeClosestVectors(v, probes)

	for i := range vs {
		vs[i], _ = vs[i].Add(l.H.Offsets)
	}

	return vs, dists
}

func (l *LatticeHash) Hash(v *vec.Vec) uint64 {
	H, _ := l.HashWithDist(v)
	return l.H.UHash.Hash(H)
}

func (l *LatticeHash) MultiHash(v *vec.Vec, probes int) []uint64 {
	H, _ := l.MultiProbeHashWithDist(v, probes)
	hashes := make([]uint64, probes)

	for i := range H {
		hashes[i] = l.H.UHash.Hash(H[i])
	}

	return hashes
}

func (l *LatticeHash) MultiHashStatic(v *vec.Vec, probes int) []uint64 {
	return l.MultiHash(v, probes)
}

func LeechLatticeClosestVector(v *vec.Vec) (*vec.Vec, float64) {
	p, dist := LeechLatticeClosestPoint(v.Coords)
	for i := range p {

		p[i] = math.Round(p[i])
	}
	return vec.NewVec(p), dist
}

func LeechLatticeClosestVectors(v *vec.Vec, numPoints int) ([]*vec.Vec, []float64) {
	points, distances := LeechLatticeClosestPoints(v.Coords, numPoints)
	out := make([]*vec.Vec, numPoints)
	dists := make([]float64, numPoints)
	for i := range out {
		for j := range points[i] {
			points[i][j] = math.Round(points[i][j])
		}
		out[i] = vec.NewVec(points[i])
		dists[i] = distances[i]
	}
	return out, dists
}

func D8Decode(f []float64) [8]float64 {
	v := [8]float64{}
	sum := 0
	farthestDist := -1.0
	farthestPos := 0
	otherDirection := 0.0
	for i := range f {
		v[i] = math.Round(f[i])
		sum += int(v[i])
		diff := f[i] - v[i]
		dist := math.Abs(diff)
		if dist > farthestDist {
			farthestDist = dist
			farthestPos = i
			if diff > 0 {

				otherDirection = v[i] + 1
			} else {
				otherDirection = v[i] - 1
			}
		}
	}
	if sum%2 == 0 {
		return v
	}
	v[farthestPos] = otherDirection
	return v
}

func E8Decode(f []float64) ([8]float64, float64) {
	y0 := D8Decode(f)
	t := [8]float64{}
	for k := range f {
		t[k] = f[k] - 0.5
	}
	y1 := D8Decode(t[:])
	for k := range y1 {
		y1[k] += 0.5
	}
	d0 := DistSquared(f, y0[:])
	d1 := DistSquared(f, y1[:])
	if d0 < d1 {
		return y0, d0
	} else {
		return y1, d1
	}
}

func LeechLatticeClosest(f []float64) ([256][3][8]float64, [256][3]float64) {
	p := [256][3][8]float64{}
	d := [256][3]float64{}
	for j := range TableVi {
		t := [24]float64{}
		pj := [8]float64{}
		for k := range pj {
			pj[k] = float64(TableVi[j][k])
		}
		for k := range t {
			t[k] = f[k] + pj[k%8]

			t[k] = t[k] / 4
		}
		p[j][0], d[j][0] = E8Decode(t[0:8])
		p[j][1], d[j][1] = E8Decode(t[8:16])
		p[j][2], d[j][2] = E8Decode(t[16:24])
		for k := 0; k < 8; k++ {

			p[j][0][k] *= 4
			p[j][1][k] *= 4
			p[j][2][k] *= 4

		}
	}
	return p, d
}

func LeechLatticeClosestPoint(f []float64) ([]float64, float64) {
	p, d := LeechLatticeClosest(f)
	best := math.MaxFloat64
	bestIndex := 0
	for j := range TableVii {
		dist := d[TableVii[j][0]][0] + d[TableVii[j][1]][1] + d[TableVii[j][2]][2]
		if dist < best {
			best = dist
			bestIndex = j
		}
	}
	bestPoint := make([]float64, 24)
	copy(bestPoint[0:8], p[TableVii[bestIndex][0]][0][:])
	copy(bestPoint[8:16], p[TableVii[bestIndex][1]][1][:])
	copy(bestPoint[16:24], p[TableVii[bestIndex][2]][2][:])

	return bestPoint, best * 16
}

func LeechLatticeClosestPoints(f []float64, numPoints int) ([][]float64, []float64) {
	p, d := LeechLatticeClosest(f)
	c := Candidates{make([]uint64, len(TableVii)), make([]float64, len(TableVii))}
	for j := range TableVii {
		c.Distances[j] = d[TableVii[j][0]][0] + d[TableVii[j][1]][1] + d[TableVii[j][2]][2]
		c.Indexes[j] = uint64(j)
	}

	sort.Sort(&c)
	bestPoints := make([][]float64, numPoints)
	for i := 0; i < numPoints; i++ {
		bestPoints[i] = make([]float64, 24)
		copy(bestPoints[i][0:8], p[TableVii[c.Indexes[i]][0]][0][:])
		copy(bestPoints[i][8:16], p[TableVii[c.Indexes[i]][1]][1][:])
		copy(bestPoints[i][16:24], p[TableVii[c.Indexes[i]][2]][2][:])

	}
	return bestPoints, c.Distances[:numPoints]
}

var TableIVa = [16][8]int8{
	{0, 0, 0, 0, 0, 0, 0, 0},
	{4, 0, 0, 0, 0, 0, 0, 0},
	{2, 2, 2, 2, 0, 0, 0, 0},
	{-2, 2, 2, 2, 0, 0, 0, 0},
	{2, 2, 0, 0, 2, 2, 0, 0},
	{-2, 2, 0, 0, 2, 2, 0, 0},
	{2, 2, 0, 0, 0, 0, 2, 2},
	{-2, 2, 0, 0, 0, 0, 2, 2},
	{2, 0, 2, 0, 2, 0, 2, 0},
	{-2, 0, 2, 0, 2, 0, 2, 0},
	{2, 0, 2, 0, 0, 2, 0, 2},
	{-2, 0, 2, 0, 0, 2, 0, 2},
	{2, 0, 0, 2, 2, 0, 0, 2},
	{-2, 0, 0, 2, 2, 0, 0, 2},
	{2, 0, 0, 2, 0, 2, 2, 0},
	{-2, 0, 0, 2, 0, 2, 2, 0},
}

var TableIVt = [18][8]int8{
	{0, 0, 0, 0, 0, 0, 0, 0},
	{2, 2, 2, 0, 0, 2, 0, 0},
	{2, 2, 0, 2, 0, 0, 0, 2},
	{2, 0, 2, 2, 0, 0, 2, 0},
	{0, 2, 2, 2, 2, 0, 0, 0},
	{2, 2, 0, 0, 2, 0, 2, 0},
	{2, 0, 2, 0, 2, 0, 0, 2},
	{2, 0, 0, 2, 2, 2, 0, 0},
	{-3, 1, 1, 1, 1, 1, 1, 1},
	{3, -1, -1, 1, 1, -1, 1, 1},
	{3, -1, 1, -1, 1, 1, 1, -1},
	{3, 1, -1, -1, 1, 1, -1, 1},
	{3, 1, 1, 1, 1, -1, -1, -1},
	{3, -1, 1, 1, -1, 1, -1, 1},
	{3, 1, -1, 1, -1, 1, 1, -1},
	{3, 1, 1, -1, -1, -1, 1, 1},
}

var TableVi = [256][8]int8{}
var TableVii = [4096][3]uint8{}

func Precompute() {
	index := 0
	for i := 0; i < 16; i++ {
		for j := 0; j < 16; j++ {
			for k := 0; k < 8; k++ {
				TableVi[index][k] = TableIVa[i][k] + TableIVt[j][k]
			}
			index++
		}
	}
	if index != 256 {
		panic("expected 256 elements")
	}
	index = 0
	for ti := 0; ti < 16; ti++ {
		t := TableIVt[ti]
		for ai := 0; ai < 16; ai++ {
			a := TableIVa[ai]
			at := [8]int8{}
			for k := 0; k < 8; k++ {
				at[k] = a[k] + t[k]
			}
			atIndex := FindTableIndex(at)
			for bi := 0; bi < 16; bi++ {
				b := TableIVa[bi]
				bt := [8]int8{}
				sum := [8]int8{}
				for k := 0; k < 8; k++ {
					bt[k] = b[k] + t[k]
					sum[k] = a[k] + b[k]
				}
				btIndex := FindTableIndex(bt)
				for ci := 0; ci < 16; ci++ {
					c := TableIVa[ci]
					s := sum
					for k := 0; k < 8; k++ {
						s[k] += c[k]
					}
					if !Is4E8Point(s) {
						continue
					}
					ct := [8]int8{}
					for k := 0; k < 8; k++ {
						ct[k] = c[k] + t[k]
					}
					ctIndex := FindTableIndex(ct)
					TableVii[index][0] = atIndex
					TableVii[index][1] = btIndex
					TableVii[index][2] = ctIndex
					index++
					break
				}
			}
		}
	}
	if index != 4096 {
		panic("Expected 4096 elements")
	}
}

func FindTableIndex(v [8]int8) uint8 {
	for i := 0; i < 256; i++ {
		if TableVi[i] == v {
			return uint8(i)
		}
	}
	panic("No matching vector found")
}

func Is4E8Point(v [8]int8) bool {
	sum := 0
	for i := range v {
		sum += int(v[i])
	}

	if sum%8 != 0 {
		return false
	}

	ok := true
	for i := range v {
		if v[i]%4 != 0 {
			ok = false
			break
		}
	}
	if ok {
		return true
	}
	for i := range v {
		m := v[i] % 4

		if m != 2 && m != -2 {
			return false
		}
	}
	return true
}

func DistSquared(f1 []float64, f2 []float64) float64 {
	d := 0.0
	for k := range f1 {
		diff := f1[k] - f2[k]
		d += diff * diff
	}
	return d
}
