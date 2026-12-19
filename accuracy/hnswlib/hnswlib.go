package hnswlib

/*
#cgo CXXFLAGS: -std=c++11 -O3 -I${SRCDIR}
#cgo LDFLAGS: -lstdc++
#include <stdlib.h>
#include <stdint.h>

typedef void* HnswIndex;

HnswIndex hnsw_new(int dim, int maxElements, int M, int efConstruction, int space_type);
void      hnsw_free(HnswIndex idx);
void      hnsw_add(HnswIndex idx, float* vec, uint32_t label);
void      hnsw_set_ef(HnswIndex idx, int ef);
void      hnsw_search(HnswIndex idx, float* query, int k, uint32_t* labels, float* dists);
void      hnsw_save(HnswIndex idx, const char* path);
HnswIndex hnsw_load(const char* path, int dim, int maxElements, int space_type);
int       hnsw_size(HnswIndex idx);
*/
import "C"
import "unsafe"

const (
	SpaceL2     = 0
	SpaceCosine = 1
)

type Index struct {
	ptr C.HnswIndex
	dim int
}

func New(dim, maxElements, M, efConstruction, space int) *Index {
	return &Index{
		ptr: C.hnsw_new(C.int(dim), C.int(maxElements), C.int(M), C.int(efConstruction), C.int(space)),
		dim: dim,
	}
}

func Load(path string, dim, maxElements, space int) *Index {
	cpath := C.CString(path)
	defer C.free(unsafe.Pointer(cpath))
	return &Index{
		ptr: C.hnsw_load(cpath, C.int(dim), C.int(maxElements), C.int(space)),
		dim: dim,
	}
}

func (idx *Index) Add(vec []float32, label uint32) {
	C.hnsw_add(idx.ptr, (*C.float)(unsafe.Pointer(&vec[0])), C.uint32_t(label))
}

func (idx *Index) SetEf(ef int) {
	C.hnsw_set_ef(idx.ptr, C.int(ef))
}

func (idx *Index) Search(query []float32, k int) (labels []uint32, dists []float32) {
	labels = make([]uint32, k)
	dists = make([]float32, k)
	C.hnsw_search(idx.ptr, (*C.float)(unsafe.Pointer(&query[0])), C.int(k),
		(*C.uint32_t)(unsafe.Pointer(&labels[0])), (*C.float)(unsafe.Pointer(&dists[0])))
	return
}

func (idx *Index) Save(path string) {
	cpath := C.CString(path)
	defer C.free(unsafe.Pointer(cpath))
	C.hnsw_save(idx.ptr, cpath)
}

func (idx *Index) Size() int {
	return int(C.hnsw_size(idx.ptr))
}

func (idx *Index) Free() {
	C.hnsw_free(idx.ptr)
}
