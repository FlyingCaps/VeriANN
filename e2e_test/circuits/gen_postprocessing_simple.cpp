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

void postprocessing_simple(int p, int L, int s, int k, int depth) {
    const int bs            = p * s;
    const int total_buckets = p * L;
    int rounds = 0;
    { int t = L; while (t > 1) { rounds++; t >>= 1; } }

    SHA3_256_Calculator sha3_calc;

    Integer **Key_A   = new Integer*[total_buckets];
    Integer **IV_A    = new Integer*[total_buckets];
    Integer **data_A  = new Integer*[total_buckets];
    Integer  *idx_A   = new Integer[total_buckets];
    Integer  *r_A     = new Integer[total_buckets];
    Integer **proof_A = new Integer*[total_buckets];
    Bit     **dir_A   = new Bit*[total_buckets];
    for (int i = 0; i < total_buckets; ++i) {
        Key_A[i]  = new Integer[1]; Key_A[i][0]  = Integer(128, 0, ALICE);
        IV_A[i]   = new Integer[1]; IV_A[i][0]   = Integer(128, 0, ALICE);
        data_A[i] = new Integer[s * 4];
        for (int j = 0; j < s * 4; ++j) data_A[i][j] = Integer(8, 0, ALICE);
        idx_A[i] = Integer(32,  0, ALICE);
        r_A[i]   = Integer(128, 0, ALICE);
        proof_A[i] = new Integer[depth * 32];
        for (int j = 0; j < depth * 32; ++j) proof_A[i][j] = Integer(8, 0, ALICE);
        dir_A[i] = new Bit[depth];
        for (int j = 0; j < depth; ++j) dir_A[i][j] = Bit(false, ALICE);
    }

    Integer *out_mask_ids   = new Integer[bs];
    Integer *out_mask_freqs = new Integer[bs];
    for (int j = 0; j < bs; ++j) out_mask_ids[j]   = Integer(32, 0, ALICE);
    for (int j = 0; j < bs; ++j) out_mask_freqs[j]  = Integer(8,  0, ALICE);
    Integer alice_hash_mask = Integer(256, 0, ALICE);
    Integer alice_tag_mask  = Integer(256, 0, ALICE);

    Integer **Key_B   = new Integer*[total_buckets];
    Integer **IV_B    = new Integer*[total_buckets];
    Integer **data_B  = new Integer*[total_buckets];
    Integer  *idx_B   = new Integer[total_buckets];
    Integer  *r_B     = new Integer[total_buckets];
    Integer **proof_B = new Integer*[total_buckets];
    Bit     **dir_B   = new Bit*[total_buckets];
    for (int i = 0; i < total_buckets; ++i) {
        Key_B[i]  = new Integer[1]; Key_B[i][0]  = Integer(128, 0, BOB);
        IV_B[i]   = new Integer[1]; IV_B[i][0]   = Integer(128, 0, BOB);
        data_B[i] = new Integer[s * 4];
        for (int j = 0; j < s * 4; ++j) data_B[i][j] = Integer(8, 0, BOB);
        idx_B[i] = Integer(32,  0, BOB);
        r_B[i]   = Integer(128, 0, BOB);
        proof_B[i] = new Integer[depth * 32];
        for (int j = 0; j < depth * 32; ++j) proof_B[i][j] = Integer(8, 0, BOB);
        dir_B[i] = new Bit[depth];
        for (int j = 0; j < depth; ++j) dir_B[i][j] = Bit(false, BOB);
    }

    Integer **ids_all   = new Integer*[total_buckets];
    Integer **roots_all = new Integer*[total_buckets];
    Integer  *idx_xor   = new Integer[total_buckets];
    Integer  *r_xor     = new Integer[total_buckets];

    for (int i = 0; i < total_buckets; ++i) {

        Integer Key = Key_A[i][0] ^ Key_B[i][0];
        Integer IV  = IV_A[i][0]  ^ IV_B[i][0];

        Integer *data_xor = new Integer[s * 4];
        for (int j = 0; j < s * 4; ++j)
            data_xor[j] = data_A[i][j] ^ data_B[i][j];

        idx_xor[i] = idx_A[i] ^ idx_B[i];
        r_xor[i]   = r_A[i]   ^ r_B[i];

        Integer *proof = new Integer[depth * 32];
        for (int j = 0; j < depth * 32; ++j)
            proof[j] = proof_A[i][j] ^ proof_B[i][j];

        Bit *directions = new Bit[depth];
        for (int j = 0; j < depth; ++j)
            directions[j] = dir_A[i][j] ^ dir_B[i][j];

        const int L_bits = s * 4 * 8;
        Integer msg(L_bits, 0);
        for (int j = 0; j < s * 4; ++j)
            for (int b = 0; b < 8; ++b)
                msg.bits[j * 8 + b] = data_xor[j].bits[b];
        Integer out_aes(L_bits, 0);
        AES_128_CTR_Calculator aes_calc;
        aes_calc.aes_128_ctr(&(Key[0].bit), &(IV[0].bit),
                             &(msg[0].bit), &(out_aes[0].bit),
                             L_bits, emp::PUBLIC, 77777);

        ids_all[i] = new Integer[s];
        for (int j = 0; j < s; ++j) {
            ids_all[i][j] = Integer(32, 0);
            for (int b = 0; b < 32; ++b)
                ids_all[i][j].bits[b] = out_aes.bits[j * 32 + b];
        }

        Integer leaf_hash_int(256, 0);
        Integer *leaf_in = new Integer[s + 2];
        leaf_in[0] = idx_xor[i];
        for (int j = 0; j < s; ++j) leaf_in[1 + j] = ids_all[i][j];
        leaf_in[s + 1] = Key;
        sha3_calc.sha3_256(&leaf_hash_int, leaf_in, s + 2);
        delete[] leaf_in;

        Integer *current_hash = new Integer[32];
        for (int byte_idx = 0; byte_idx < 32; ++byte_idx) {
            current_hash[byte_idx] = Integer(8, 0);
            for (int bit_idx = 0; bit_idx < 8; ++bit_idx)
                current_hash[byte_idx].bits[bit_idx] = leaf_hash_int.bits[byte_idx * 8 + bit_idx];
        }

        Integer *hash_input = new Integer[64];
        for (int level = 0; level < depth; ++level) {
            Bit dir = directions[level];

            for (int byte_idx = 0; byte_idx < 32; ++byte_idx) {
                hash_input[byte_idx]      = current_hash[byte_idx].select(dir, proof[level * 32 + byte_idx]);
                hash_input[32 + byte_idx] = proof[level * 32 + byte_idx].select(dir, current_hash[byte_idx]);
            }
            Integer parent_hash(256, 0);
            sha3_calc.sha3_256(&parent_hash, hash_input, 64);
            for (int byte_idx = 0; byte_idx < 32; ++byte_idx) {
                current_hash[byte_idx] = Integer(8, 0);
                for (int bit_idx = 0; bit_idx < 8; ++bit_idx)
                    current_hash[byte_idx].bits[bit_idx] = parent_hash.bits[byte_idx * 8 + bit_idx];
            }
        }
        roots_all[i] = current_hash;

        delete[] data_xor;
        delete[] proof;
        delete[] directions;
        delete[] hash_input;
        delete[] Key_A[i];  delete[] IV_A[i];  delete[] data_A[i];
        delete[] proof_A[i]; delete[] dir_A[i];
        delete[] Key_B[i];  delete[] IV_B[i];  delete[] data_B[i];
        delete[] proof_B[i]; delete[] dir_B[i];
    }
    delete[] Key_A;  delete[] IV_A;  delete[] data_A;  delete[] proof_A;  delete[] dir_A;
    delete[] Key_B;  delete[] IV_B;  delete[] data_B;  delete[] proof_B;  delete[] dir_B;
    delete[] idx_A;  delete[] idx_B;
    delete[] r_A;    delete[] r_B;

    Integer **table_roots = new Integer*[L];
    for (int t = 0; t < L; ++t) {
        table_roots[t] = new Integer[32];
        for (int byte_idx = 0; byte_idx < 32; ++byte_idx)
            table_roots[t][byte_idx] = roots_all[t * p][byte_idx];
        for (int i = 1; i < p; ++i)
            for (int byte_idx = 0; byte_idx < 32; ++byte_idx)
                table_roots[t][byte_idx] = table_roots[t][byte_idx] & roots_all[t * p + i][byte_idx];
    }
    for (int i = 0; i < total_buckets; ++i) delete[] roots_all[i];
    delete[] roots_all;

    Integer *rt_sha3_in = new Integer[32 * L];
    for (int t = 0; t < L; ++t)
        for (int byte_idx = 0; byte_idx < 32; ++byte_idx)
            rt_sha3_in[t * 32 + byte_idx] = table_roots[t][byte_idx];
    for (int t = 0; t < L; ++t) delete[] table_roots[t];
    delete[] table_roots;

    Integer rt_hash(256, 0);
    sha3_calc.sha3_256(&rt_hash, rt_sha3_in, 32 * L);
    delete[] rt_sha3_in;

    Integer rt(256, 0);
    for (int byte_idx = 0; byte_idx < 32; ++byte_idx)
        for (int bit_idx = 0; bit_idx < 8; ++bit_idx)
            rt.bits[byte_idx * 8 + bit_idx] = rt_hash.bits[byte_idx * 8 + bit_idx];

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
    for (int i = 0; i < total_buckets; ++i) delete[] ids_all[i];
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

    Integer *tag_in = new Integer[2 * total_buckets];
    for (int i = 0; i < total_buckets; ++i) tag_in[i]                 = idx_xor[i];
    for (int i = 0; i < total_buckets; ++i) tag_in[total_buckets + i] = r_xor[i];
    Integer tag(256, 0);
    sha3_calc.sha3_256(&tag, tag_in, 2 * total_buckets);
    delete[] tag_in;
    delete[] idx_xor;
    delete[] r_xor;

    Integer *hash_in = new Integer[1 + 2 * bs];
    hash_in[0] = tag;
    for (int j = 0; j < bs; ++j) hash_in[1 + j]      = cur_ids[0][j];
    for (int j = 0; j < bs; ++j) hash_in[1 + bs + j] = cur_freqs[0][j];
    Integer hash_local(256, 0);
    sha3_calc.sha3_256(&hash_local, hash_in, 1 + 2 * bs);
    delete[] hash_in;

    Integer blob       = hash_local ^ rt ^ alice_hash_mask;
    Integer masked_tag = tag ^ alice_tag_mask;

    uint8_t blob_bytes[32];
    uint8_t tag_bytes[32];
    for (int j = 0; j < bs; ++j)
        (cur_ids[0][j]   ^ out_mask_ids[j]).reveal<int32_t>(BOB);
    for (int j = 0; j < bs; ++j)
        (cur_freqs[0][j] ^ out_mask_freqs[j]).reveal<int32_t>(BOB);
    blob.reveal<uint8_t>(blob_bytes, BOB);
    masked_tag.reveal<uint8_t>(tag_bytes, BOB);

    delete[] cur_ids[0];
    delete[] cur_freqs[0];
    delete[] cur_ids;
    delete[] cur_freqs;
    delete[] out_mask_ids;
    delete[] out_mask_freqs;
}

int main(int argc, char** argv) {
    int p = 2, L = 4, s = 8, k = 10, depth = 17;
    string circuit_file = "postprocessing_simple.txt";
    if (argc >= 2) p            = atoi(argv[1]);
    if (argc >= 3) L            = atoi(argv[2]);
    if (argc >= 4) s            = atoi(argv[3]);
    if (argc >= 5) k            = atoi(argv[4]);
    if (argc >= 6) depth        = atoi(argv[5]);
    if (argc >= 7) circuit_file = string(argv[6]);
    if (argc > 7) {
        cerr << "Usage: " << argv[0] << " [p] [L] [s] [k] [depth] [circuit_file]" << endl;
        return 1;
    }
    { int t = L; while (t > 1) {
        if (t & 1) { cerr << "L must be a power of 2" << endl; return 1; }
        t >>= 1;
    } }
    if (k > p * s) { cerr << "k must be <= p*s" << endl; return 1; }

    int rounds = 0; { int t = L; while (t > 1) { rounds++; t >>= 1; } }
    int bs = p * s;
    int buckets = p * L;

    int bits_per_bucket = 256 + 32 * s + 32 + 128 + 8 * depth * 32 + depth;
    printf("gen_postprocessing_simple: p=%d L=%d s=%d k=%d depth=%d bs=%d rounds=%d buckets=%d\n",
           p, L, s, k, depth, bs, rounds, buckets);

    int alice_extra = bs * 32 + bs * 8 + 256 + 256;
    printf("  alice_bits=%d  bob_bits=%d\n",
           buckets * bits_per_bucket + alice_extra, buckets * bits_per_bucket);
    printf("  output_bits=%d  (bs*32 masked_ids + bs*8 masked_freqs + 256 blob + 256 masked_tag)\n",
           bs * 32 + bs * 8 + 256 + 256);
    printf("  -> then run gen_level4 n=%d k=%d as topk circuit (uses tag)\n", bs, k);
    printf("  -> %s\n", circuit_file.c_str());

    setup_plain_prot(true, circuit_file.c_str());
    postprocessing_simple(p, L, s, k, depth);
    finalize_plain_prot();
    return 0;
}
