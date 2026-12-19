#include "emp-tool/emp-tool.h"
#include "emp-ag2pc/emp-ag2pc.h"
#include <cstdio>
#include <chrono>
#include <vector>
using namespace emp;

static uint64_t io_bytes(NetIO* a, NetIO* b) {
    return a->send_counter + a->recv_counter + b->send_counter + b->recv_counter;
}

static void bridge(AG2PCProtocol& P, const SecureWires& up, SecureWires& down) {
    const int n = (int)down.size();
    std::vector<unsigned char> mine(n), theirs(n);
    BlockVec my_mac(n), my_key(n);
    for (int i = 0; i < n; ++i) {
        my_mac[i] = up.wire_bundle[i].mac ^ down.wire_bundle[i].mac;
        my_key[i] = up.wire_bundle[i].key ^ down.wire_bundle[i].key;
        mine[i]   = (unsigned char)LSB(my_mac[i]);
    }
    auto send_side = [&]() {
        char D[Hash::DIGEST_SIZE];
        Hash::hash_once(D, my_mac.data(), (size_t)n * sizeof(block));
        P.io->send_data(mine.data(), n);
        P.io->send_data(D, Hash::DIGEST_SIZE);
        P.io->flush();
    };
    auto recv_side = [&]() {
        char Dp[Hash::DIGEST_SIZE];
        P.io->recv_data(theirs.data(), n);
        P.io->recv_data(Dp, Hash::DIGEST_SIZE);
        BlockVec exp(n);
        for (int i = 0; i < n; ++i)
            exp[i] = my_key[i] ^ (select_mask[theirs[i] & 1] & P.Delta);
        char De[Hash::DIGEST_SIZE];
        Hash::hash_once(De, exp.data(), (size_t)n * sizeof(block));
        if (memcmp(De, Dp, Hash::DIGEST_SIZE) != 0)
            error("bridge: mask-difference MAC check failed");
    };
    if (P.is_garbler()) { send_side(); recv_side(); }
    else                { recv_side(); send_side(); }

    BlockVec lab(n);
    if (P.is_garbler()) {
        for (int i = 0; i < n; ++i) {
            down.Lambda[i] = (up.Lambda[i] ^ mine[i] ^ theirs[i]) & 1;
            lab[i] = down.label0[i] ^ (select_mask[down.Lambda[i]] & P.Delta);
        }
        P.io->send_data(lab.data(), (size_t)n * sizeof(block));
        P.io->flush();
    } else {
        for (int i = 0; i < n; ++i) down.Lambda[i] = (up.Lambda[i] ^ mine[i] ^ theirs[i]) & 1;
        P.io->recv_data(lab.data(), (size_t)n * sizeof(block));
        for (int i = 0; i < n; ++i) down.eval_label[i] = lab[i];
    }
}

int main(int argc, char** argv) {
    int party = (argc > 1) ? atoi(argv[1]) : 1;
    int port  = getenv("EMP_PORT") ? atoi(getenv("EMP_PORT")) : 43970;
    int W     = getenv("BRIDGE_W") ? atoi(getenv("BRIDGE_W")) : 57345;
    const char* peer = getenv("EMP_PEER_IP");

    NetIO io(party == ALICE ? nullptr : (peer ? peer : "127.0.0.1"), port);
    ThreadPool pool(4);
    AG2PCSession sess(&io, &pool, party);
    auto& P = sess.protocol();

    int NR = getenv("NR") ? atoi(getenv("NR")) : 32;
    int SS = getenv("SS") ? atoi(getenv("SS")) : 64;
    int IDB= getenv("IDB")? atoi(getenv("IDB")): 24;
    int levels = 0; for (int t = NR; t > 1; t >>= 1) ++levels;
    int per_level = NR * SS * IDB;
    int roots     = NR * 256 + 1;

    std::vector<int> widths;
    for (int i = 0; i <= levels; ++i) widths.push_back(per_level);
    widths.push_back(roots);

    uint64_t total_b = 0; double total_ms = 0; long total_w = 0;
    for (int w : widths) {
        SecureWires up   = sess.fresh_wires(ALICE, w);
        SecureWires down = sess.fresh_wires(ALICE, w);
        uint64_t b0 = io_bytes(P.io, P.sib);
        auto t0 = std::chrono::high_resolution_clock::now();
        bridge(P, up, down);
        auto t1 = std::chrono::high_resolution_clock::now();
        uint64_t db = io_bytes(P.io, P.sib) - b0;
        double dms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        total_b += db; total_ms += dms; total_w += w;
        if (party == ALICE)
            printf("STEP width=%d bytes=%llu ms=%.1f\n", w,
                   (unsigned long long)db, dms);
    }
    if (party == ALICE) {
        printf("SCHEDULE NR=%d s=%d id=%d  bridges=%zu  wires=%ld\n",
               NR, SS, IDB, widths.size(), total_w);
        printf("  bytes=%llu (%.2f MB)  time=%.1f ms  (%.1f B per wire)\n",
               (unsigned long long)total_b, total_b/1e6, total_ms,
               (double)total_b/total_w);
    }
    return 0;
}
