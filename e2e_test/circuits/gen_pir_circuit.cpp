#include "emp-tool/emp-tool.h"
#include <string>
#include <cstdlib>
#include <cstdio>
using namespace emp;
using std::string;
using std::cerr;
using std::cout;
using std::endl;

static void bitonic_half_gc(Integer* key, Integer* data, int lo, int n, Bit acc) {
    if (n > 1) {
        int m = n / 2;
        bitonic_sort(key, data, lo,     m,     !acc);
        bitonic_sort(key, data, lo + m, n - m,  acc);
        m = greatestPowerOfTwoLessThan(n);
        for (int i = lo; i < lo + n - m; i++)
            cmp_swap(key, data, i, i + m, acc);
    }
}

static void sort_dedup_gc(Integer* data, Integer* freq, int l) {
    Integer data_zero(32, 0);
    Integer freq_zero(8,  0);
    sort(data, l, freq, false);
    freq[0] = freq[0].select(data[0].equal(data_zero), freq_zero);
    for (int j = 1; j < l; ++j) {
        Bit dup  = data[j].equal(data[j-1]);
        Bit zero = data[j].equal(data_zero);
        freq[j-1] = freq[j-1].select(dup & !zero, freq[j-1] + freq[j]);
        freq[j]   = freq[j].select(dup | zero,    freq_zero);
    }
    bitonic_half_gc(freq, data, 0, l, Bit(false, PUBLIC));
}

static Integer iv_from_idx(const Integer& idx) {
    Integer iv(128, 0);
    for (int b = 0; b < 32; ++b) iv.bits[b] = idx.bits[b];

    return iv;
}

void pir_phase1(int L, int p, int s, int  , int d) {
    const int Q  = L * p;
    const int bs = p * s;

    int rounds = 0;
    { int t = L; while (t > 1) { rounds++; t >>= 1; } }

    SHA3_256_Calculator sha3_calc;

    Integer **c_A    = new Integer*[Q];
    Integer  *idx_A  = new Integer[Q];
    Integer **path_A = new Integer*[Q];
    Bit     **dir_A  = new Bit*[Q];
    for (int i = 0; i < Q; ++i) {
        c_A[i] = new Integer[s * 4];
        for (int b = 0; b < s * 4; ++b) c_A[i][b] = Integer(8, 0, ALICE);
        idx_A[i] = Integer(32, 0, ALICE);
        path_A[i] = new Integer[d * 32];
        for (int b = 0; b < d * 32; ++b) path_A[i][b] = Integer(8, 0, ALICE);
        dir_A[i] = new Bit[d];
        for (int b = 0; b < d; ++b) dir_A[i][b] = Bit(false, ALICE);
    }
    Integer *K_A = new Integer[L];
    for (int t = 0; t < L; ++t) K_A[t] = Integer(128, 0, ALICE);

    Integer state_A = Integer(128, 0, ALICE);

    Integer *out_mask_ids   = new Integer[bs];
    Integer *out_mask_freqs = new Integer[bs];
    for (int j = 0; j < bs; ++j) out_mask_ids[j]   = Integer(32, 0, ALICE);
    for (int j = 0; j < bs; ++j) out_mask_freqs[j] = Integer(8,  0, ALICE);
    Integer alice_hash_mask  = Integer(256, 0, ALICE);
    Integer alice_state_mask = Integer(128, 0, ALICE);

    Integer **c_B    = new Integer*[Q];
    Integer  *idx_B  = new Integer[Q];
    Integer **path_B = new Integer*[Q];
    Bit     **dir_B  = new Bit*[Q];
    for (int i = 0; i < Q; ++i) {
        c_B[i] = new Integer[s * 4];
        for (int b = 0; b < s * 4; ++b) c_B[i][b] = Integer(8, 0, BOB);
        idx_B[i] = Integer(32, 0, BOB);
        path_B[i] = new Integer[d * 32];
        for (int b = 0; b < d * 32; ++b) path_B[i][b] = Integer(8, 0, BOB);
        dir_B[i] = new Bit[d];
        for (int b = 0; b < d; ++b) dir_B[i][b] = Bit(false, BOB);
    }
    Integer *K_B = new Integer[L];
    for (int t = 0; t < L; ++t) K_B[t] = Integer(128, 0, BOB);

    Integer state_B = Integer(128, 0, BOB);

    Integer *K = new Integer[L];
    for (int t = 0; t < L; ++t) K[t] = K_A[t] ^ K_B[t];

    Integer **ids_all   = new Integer*[Q];
    Integer **roots_all = new Integer*[Q];

    for (int i = 0; i < Q; ++i) {
        const int t = i / p;

        Integer *c = new Integer[s * 4];
        for (int b = 0; b < s * 4; ++b) c[b] = c_A[i][b] ^ c_B[i][b];

        Integer idx = idx_A[i] ^ idx_B[i];

        Integer *path = new Integer[d * 32];
        for (int b = 0; b < d * 32; ++b) path[b] = path_A[i][b] ^ path_B[i][b];

        Bit *dir = new Bit[d];
        for (int b = 0; b < d; ++b) dir[b] = dir_A[i][b] ^ dir_B[i][b];

        const int L_bits = s * 4 * 8;
        Integer msg(L_bits, 0);
        for (int b = 0; b < s * 4; ++b)
            for (int z = 0; z < 8; ++z)
                msg.bits[b * 8 + z] = c[b].bits[z];
        Integer iv = iv_from_idx(idx);
        Integer out_aes(L_bits, 0);
        AES_128_CTR_Calculator aes_calc;
        aes_calc.aes_128_ctr(&(K[t][0].bit), &(iv[0].bit),
                             &(msg[0].bit), &(out_aes[0].bit),
                             L_bits, emp::PUBLIC, 77777);

        ids_all[i] = new Integer[s];
        for (int j = 0; j < s; ++j) {
            ids_all[i][j] = Integer(32, 0);
            for (int z = 0; z < 32; ++z)
                ids_all[i][j].bits[z] = out_aes.bits[j * 32 + z];
        }

        Integer *leaf_in = new Integer[s * 4 + 1];
        for (int b = 0; b < s * 4; ++b) leaf_in[b] = c[b];
        leaf_in[s * 4] = idx;
        Integer leaf_hash_int(256, 0);
        sha3_calc.sha3_256(&leaf_hash_int, leaf_in, s * 4 + 1);
        delete[] leaf_in;

        Integer *current_hash = new Integer[32];
        for (int byte_idx = 0; byte_idx < 32; ++byte_idx) {
            current_hash[byte_idx] = Integer(8, 0);
            for (int z = 0; z < 8; ++z)
                current_hash[byte_idx].bits[z] = leaf_hash_int.bits[byte_idx * 8 + z];
        }

        Integer *hash_input = new Integer[64];
        for (int level = 0; level < d; ++level) {
            Bit  drv = dir[level];

            for (int byte_idx = 0; byte_idx < 32; ++byte_idx) {
                hash_input[byte_idx] =
                    current_hash[byte_idx].select(drv, path[level * 32 + byte_idx]);
                hash_input[32 + byte_idx] =
                    path[level * 32 + byte_idx].select(drv, current_hash[byte_idx]);
            }
            Integer parent_hash(256, 0);
            sha3_calc.sha3_256(&parent_hash, hash_input, 64);
            for (int byte_idx = 0; byte_idx < 32; ++byte_idx) {
                current_hash[byte_idx] = Integer(8, 0);
                for (int z = 0; z < 8; ++z)
                    current_hash[byte_idx].bits[z] = parent_hash.bits[byte_idx * 8 + z];
            }
        }
        roots_all[i] = current_hash;

        delete[] c;
        delete[] path;
        delete[] dir;
        delete[] hash_input;
        delete[] c_A[i];     delete[] path_A[i];  delete[] dir_A[i];
        delete[] c_B[i];     delete[] path_B[i];  delete[] dir_B[i];
    }
    delete[] c_A;    delete[] c_B;
    delete[] path_A; delete[] path_B;
    delete[] dir_A;  delete[] dir_B;
    delete[] idx_A;  delete[] idx_B;
    delete[] K_A;    delete[] K_B;
    delete[] K;

    Integer **rt_t_bytes = new Integer*[L];
    for (int t = 0; t < L; ++t) {
        rt_t_bytes[t] = new Integer[32];
        for (int byte_idx = 0; byte_idx < 32; ++byte_idx)
            rt_t_bytes[t][byte_idx] = roots_all[t * p][byte_idx];
        for (int j = 1; j < p; ++j)
            for (int byte_idx = 0; byte_idx < 32; ++byte_idx)
                rt_t_bytes[t][byte_idx] = rt_t_bytes[t][byte_idx] & roots_all[t * p + j][byte_idx];
    }
    for (int i = 0; i < Q; ++i) delete[] roots_all[i];
    delete[] roots_all;

    Integer *rt_packed = new Integer[L];
    for (int t = 0; t < L; ++t) {
        rt_packed[t] = Integer(256, 0);
        for (int byte_idx = 0; byte_idx < 32; ++byte_idx)
            for (int z = 0; z < 8; ++z)
                rt_packed[t].bits[byte_idx * 8 + z] = rt_t_bytes[t][byte_idx].bits[z];
    }
    for (int t = 0; t < L; ++t) delete[] rt_t_bytes[t];
    delete[] rt_t_bytes;

    Integer combined_rt(256, 0);
    sha3_calc.sha3_256(&combined_rt, rt_packed, L);
    delete[] rt_packed;

    Integer state = state_A ^ state_B;

    Integer data_zero(32, 0);
    Integer freq_zero(8,  0);
    Integer freq_one (8,  1, PUBLIC);

    int cur_n = L;
    Integer **cur_ids   = new Integer*[cur_n];
    Integer **cur_freqs = new Integer*[cur_n];

    for (int t = 0; t < L; ++t) {
        cur_ids[t]   = new Integer[bs];
        cur_freqs[t] = new Integer[bs];
        for (int bi = 0; bi < p; ++bi)
            for (int j = 0; j < s; ++j) {
                cur_ids[t][bi * s + j]   = ids_all[t * p + bi][j];
                cur_freqs[t][bi * s + j] = freq_one;
            }
        if (p > 1) {
            sort(cur_ids[t], bs, cur_freqs[t], false);
            for (int i = 1; i < bs; ++i) {
                Bit is_dup(false, PUBLIC);
                int chk = (p - 1 < i) ? p - 1 : i;
                for (int jj = 1; jj <= chk; ++jj)
                    is_dup = is_dup | cur_ids[t][i].equal(cur_ids[t][i - jj]);
                cur_ids[t][i]   = cur_ids[t][i].select(is_dup,   data_zero);
                cur_freqs[t][i] = cur_freqs[t][i].select(is_dup, freq_zero);
            }
        }
    }
    for (int i = 0; i < Q; ++i) delete[] ids_all[i];
    delete[] ids_all;

    for (int r = 0; r < rounds; ++r) {
        int next_n = cur_n / 2;
        Integer **next_ids   = new Integer*[next_n];
        Integer **next_freqs = new Integer*[next_n];
        for (int i = 0; i < next_n; ++i) {
            int total = 2 * bs;
            Integer *comb_ids   = new Integer[total];
            Integer *comb_freqs = new Integer[total];
            for (int j = 0; j < bs; ++j) {
                comb_ids[j]        = cur_ids[2 * i][j];
                comb_freqs[j]      = cur_freqs[2 * i][j];
                comb_ids[bs + j]   = cur_ids[2 * i + 1][j];
                comb_freqs[bs + j] = cur_freqs[2 * i + 1][j];
            }
            sort_dedup_gc(comb_ids, comb_freqs, total);

            next_ids[i]   = new Integer[bs];
            next_freqs[i] = new Integer[bs];
            for (int j = 0; j < bs; ++j) {
                next_ids[i][j]   = comb_ids[j];
                next_freqs[i][j] = comb_freqs[j];
            }
            delete[] comb_ids;
            delete[] comb_freqs;
        }
        for (int t = 0; t < cur_n; ++t) {
            delete[] cur_ids[t];
            delete[] cur_freqs[t];
        }
        delete[] cur_ids;
        delete[] cur_freqs;
        cur_ids   = next_ids;
        cur_freqs = next_freqs;
        cur_n     = next_n;
    }

    Integer *hash_in = new Integer[1 + 2 * bs];
    hash_in[0] = state;
    for (int j = 0; j < bs; ++j) hash_in[1 + j]      = cur_ids[0][j];
    for (int j = 0; j < bs; ++j) hash_in[1 + bs + j] = cur_freqs[0][j];
    Integer hash_local(256, 0);
    sha3_calc.sha3_256(&hash_local, hash_in, 1 + 2 * bs);
    delete[] hash_in;

    Integer blob         = hash_local ^ combined_rt ^ alice_hash_mask;
    Integer masked_state = state      ^ alice_state_mask;

    uint8_t blob_bytes[32];
    uint8_t state_bytes[16];
    for (int j = 0; j < bs; ++j)
        (cur_ids[0][j]   ^ out_mask_ids[j]).reveal<int32_t>(BOB);
    for (int j = 0; j < bs; ++j)
        (cur_freqs[0][j] ^ out_mask_freqs[j]).reveal<int32_t>(BOB);
    blob.reveal<uint8_t>(blob_bytes, BOB);
    masked_state.reveal<uint8_t>(state_bytes, BOB);

    delete[] cur_ids[0];
    delete[] cur_freqs[0];
    delete[] cur_ids;
    delete[] cur_freqs;
    delete[] out_mask_ids;
    delete[] out_mask_freqs;
}

int main(int argc, char** argv) {
    int L = 4, p = 2, s = 8, k = 10, d = 17;
    string circuit_file = "pir_phase1.txt";
    if (argc >= 2) L            = atoi(argv[1]);
    if (argc >= 3) p            = atoi(argv[2]);
    if (argc >= 4) s            = atoi(argv[3]);
    if (argc >= 5) k            = atoi(argv[4]);
    if (argc >= 6) d            = atoi(argv[5]);
    if (argc >= 7) circuit_file = string(argv[6]);
    if (argc > 7) {
        cerr << "Usage: " << argv[0] << " [L] [p] [s] [k] [d] [circuit_file]" << endl;
        return 1;
    }
    { int t = L; while (t > 1) {
        if (t & 1) { cerr << "L must be a power of 2" << endl; return 1; }
        t >>= 1;
    } }
    int bs = p * s;
    if (k > bs) { cerr << "k must be <= p*s" << endl; return 1; }

    int Q = L * p;
    int rounds = 0; { int t = L; while (t > 1) { rounds++; t >>= 1; } }

    int per_query_bits = s * 4 * 8 + 32 + d * 32 * 8 + d;
    int alice_query_bits = Q * per_query_bits;
    int alice_table_bits = L * 128;
    int alice_state_bits = 128;
    int alice_mask_bits  = bs * 32 + bs * 8 + 256 + 128;
    int alice_total = alice_query_bits + alice_table_bits + alice_state_bits + alice_mask_bits;
    int bob_total   = alice_query_bits + alice_table_bits + alice_state_bits;
    int output_bits = bs * 32 + bs * 8 + 256 + 128;

    printf("gen_pir_circuit: L=%d p=%d s=%d k=%d d=%d  Q=%d bs=%d rounds=%d\n",
           L, p, s, k, d, Q, bs, rounds);
    printf("  alice_bits=%d  bob_bits=%d  output_bits=%d\n",
           alice_total, bob_total, output_bits);
    printf("  output: bs*32 masked_ids + bs*8 masked_freqs + 256 blob + 128 masked_state\n");
    printf("  -> %s\n", circuit_file.c_str());

    setup_plain_prot(true, circuit_file.c_str());
    pir_phase1(L, p, s, k, d);
    finalize_plain_prot();
    return 0;
}
