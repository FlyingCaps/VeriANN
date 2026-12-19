#include <cstring>
#include <stdint.h>
#include <stdlib.h>
#include "hnswlib.h"

extern "C" {

typedef void* HnswIndex;

struct HnswWrapper {
    hnswlib::SpaceInterface<float>* space;
    hnswlib::HierarchicalNSW<float>* alg;
    int dim;
    int space_type;
};

static void normalize(float* vec, int dim) {
    float norm = 0.0f;
    for (int i = 0; i < dim; i++) norm += vec[i] * vec[i];
    norm = 1.0f / (sqrtf(norm) + 1e-12f);
    for (int i = 0; i < dim; i++) vec[i] *= norm;
}

HnswIndex hnsw_new(int dim, int maxElements, int M, int efConstruction, int space_type) {
    HnswWrapper* w = new HnswWrapper();
    w->dim = dim;
    w->space_type = space_type;
    if (space_type == 1) {
        w->space = new hnswlib::InnerProductSpace(dim);
    } else {
        w->space = new hnswlib::L2Space(dim);
    }
    w->alg = new hnswlib::HierarchicalNSW<float>(w->space, maxElements, M, efConstruction);
    return (HnswIndex)w;
}

void hnsw_free(HnswIndex idx) {
    HnswWrapper* w = (HnswWrapper*)idx;
    delete w->alg;
    delete w->space;
    delete w;
}

void hnsw_add(HnswIndex idx, float* vec, uint32_t label) {
    HnswWrapper* w = (HnswWrapper*)idx;
    if (w->space_type == 1) {
        float tmp[w->dim];
        memcpy(tmp, vec, w->dim * sizeof(float));
        normalize(tmp, w->dim);
        w->alg->addPoint(tmp, (hnswlib::labeltype)label);
    } else {
        w->alg->addPoint(vec, (hnswlib::labeltype)label);
    }
}

void hnsw_set_ef(HnswIndex idx, int ef) {
    HnswWrapper* w = (HnswWrapper*)idx;
    w->alg->ef_ = ef;
}

void hnsw_search(HnswIndex idx, float* query, int k, uint32_t* labels, float* dists) {
    HnswWrapper* w = (HnswWrapper*)idx;
    float* q = query;
    float tmp[w->dim];
    if (w->space_type == 1) {
        memcpy(tmp, query, w->dim * sizeof(float));
        normalize(tmp, w->dim);
        q = tmp;
    }
    auto result = w->alg->searchKnn(q, k);
    int i = (int)result.size() - 1;
    while (!result.empty() && i >= 0) {
        labels[i] = (uint32_t)result.top().second;
        dists[i]  = result.top().first;
        result.pop();
        i--;
    }
}

void hnsw_save(HnswIndex idx, const char* path) {
    HnswWrapper* w = (HnswWrapper*)idx;
    w->alg->saveIndex(std::string(path));
}

HnswIndex hnsw_load(const char* path, int dim, int maxElements, int space_type) {
    HnswWrapper* w = new HnswWrapper();
    w->dim = dim;
    w->space_type = space_type;
    if (space_type == 1) {
        w->space = new hnswlib::InnerProductSpace(dim);
    } else {
        w->space = new hnswlib::L2Space(dim);
    }
    w->alg = new hnswlib::HierarchicalNSW<float>(w->space, std::string(path), false, maxElements);
    return (HnswIndex)w;
}

int hnsw_size(HnswIndex idx) {
    HnswWrapper* w = (HnswWrapper*)idx;
    return (int)w->alg->cur_element_count;
}

}
