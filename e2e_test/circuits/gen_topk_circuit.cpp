#include "emp-tool/emp-tool.h"
#include <string>
#include <cstdlib>
using namespace emp;
using std::cout;
using std::cerr;
using std::endl;
using std::string;

void topk_phase2(int n, int k) {

    Integer *alice_int_mask  = new Integer[n];
    Integer *alice_freq_mask = new Integer[n];

    for (int j = 0; j < n; ++j) alice_int_mask[j]  = Integer(32, 0, ALICE);
    for (int j = 0; j < n; ++j) alice_freq_mask[j] = Integer(8,  0, ALICE);

    Integer alice_hash_mask  = Integer(256, 0, ALICE);
    Integer alice_state_mask = Integer(STATE_BITS, 0, ALICE);

    Integer *out_mask_topk_ids = new Integer[k];
    for (int j = 0; j < k; ++j) out_mask_topk_ids[j] = Integer(32, 0, ALICE);

    Integer out_mask_topk_hash = Integer(256, 0, ALICE);

    Integer *bob_int  = new Integer[n];
    Integer *bob_freq = new Integer[n];

    for (int j = 0; j < n; ++j) bob_int[j]  = Integer(32, 0, BOB);
    for (int j = 0; j < n; ++j) bob_freq[j] = Integer(8,  0, BOB);

    Integer bob_hash  = Integer(256, 0, BOB);
    Integer bob_state = Integer(STATE_BITS, 0, BOB);

    Integer *data = new Integer[n];
    Integer *freq = new Integer[n];
    for (int j = 0; j < n; ++j) {
        data[j] = bob_int[j]  ^ alice_int_mask[j];
        freq[j] = bob_freq[j] ^ alice_freq_mask[j];
    }
    Integer recovered_blob = bob_hash  ^ alice_hash_mask;
    Integer state          = bob_state ^ alice_state_mask;

    SHA3_256_Calculator sha3_calc;

    Integer *hash_in_local = new Integer[1 + 2 * n];
    hash_in_local[0] = state;
    for (int j = 0; j < n; ++j) hash_in_local[1 + j]     = data[j];
    for (int j = 0; j < n; ++j) hash_in_local[1 + n + j] = freq[j];
    Integer hash_local = Integer(256, 0);
    sha3_calc.sha3_256(&hash_local, hash_in_local, 1 + 2 * n);

    Integer combined_rt = recovered_blob ^ hash_local;

    sort(freq, n, data, Bit(false, PUBLIC));

    Integer *final_in = new Integer[k + 2];
    for (int j = 0; j < k; ++j) final_in[j] = data[j];
    final_in[k]     = state;
    final_in[k + 1] = combined_rt;
    Integer final_commit = Integer(256, 0);
    sha3_calc.sha3_256(&final_commit, final_in, k + 2);

    for (int j = 0; j < k; ++j) {
        Integer masked = data[j] ^ out_mask_topk_ids[j];
        masked.reveal<int32_t>(BOB);
    }

    Integer masked_final = final_commit ^ out_mask_topk_hash;
    uint8_t output_bytes[32];
    masked_final.reveal<uint8_t>(output_bytes, BOB);

    delete[] alice_int_mask;
    delete[] alice_freq_mask;
    delete[] out_mask_topk_ids;
    delete[] bob_int;
    delete[] bob_freq;
    delete[] data;
    delete[] freq;
    delete[] hash_in_local;
    delete[] final_in;
}

int main(int argc, char** argv) {
    int n = 16;
    int k = 10;
    string circuit_file = "pir_phase2.txt";

    if (argc >= 2) n = atoi(argv[1]);
    if (argc >= 3) k = atoi(argv[2]);
    if (argc >= 4) circuit_file = string(argv[3]);
    if (argc > 4) {
        cerr << "Usage: " << argv[0] << " [n] [k] [circuit_file]" << endl;
        cerr << "  n: phase-1 output length (= p*s). Default 16." << endl;
        cerr << "  k: top-k size. Default 10." << endl;
        return 1;
    }
    if (k > n) {
        cerr << "Error: k (" << k << ") must be <= n (" << n << ")" << endl;
        return 1;
    }

    cout << "gen_topk_circuit: n=" << n << "  k=" << k
         << "  -> " << circuit_file << endl;

    setup_plain_prot(true, circuit_file.c_str());
    topk_phase2(n, k);
    finalize_plain_prot();
    return 0;
}
