#include "emp-tool/emp-tool.h"
#include "emp-ag2pc/emp-ag2pc.h"
#include <cstdio>
#include <vector>
using namespace emp;

static std::vector<unsigned char>
bridge_open(AG2PCProtocol& P, const SecureWires& up, const SecureWires& down,
            int tamper_bit  ) {
    const int n = (int)down.size();
    std::vector<unsigned char> mine(n), theirs(n);
    BlockVec my_mac(n), my_key(n);
    for (int i = 0; i < n; ++i) {
        my_mac[i] = up.wire_bundle[i].mac ^ down.wire_bundle[i].mac;
        my_key[i] = up.wire_bundle[i].key ^ down.wire_bundle[i].key;
        mine[i]   = (unsigned char)LSB(my_mac[i]);
    }
    if (tamper_bit >= 0 && tamper_bit < n) mine[tamper_bit] ^= 1;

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
            error("BRIDGE ABORT: mask-difference MAC check failed");
    };
    if (P.is_garbler()) { send_side(); recv_side(); }
    else                { recv_side(); send_side(); }

    std::vector<unsigned char> delta(n);
    for (int i = 0; i < n; ++i) delta[i] = (mine[i] ^ theirs[i]) & 1;
    return delta;
}

static void bridge_install(AG2PCProtocol& P, const SecureWires& up,
                           SecureWires& down,
                           const std::vector<unsigned char>& delta) {
    const int n = (int)down.size();
    BlockVec lab(n);
    for (int i = 0; i < n; ++i) down.Lambda[i] = (up.Lambda[i] ^ delta[i]) & 1;
    if (P.is_garbler()) {
        for (int i = 0; i < n; ++i)
            lab[i] = down.label0[i] ^ (select_mask[down.Lambda[i]] & P.Delta);
        P.io->send_data(lab.data(), (size_t)n * sizeof(block));
        P.io->flush();
    } else {
        P.io->recv_data(lab.data(), (size_t)n * sizeof(block));
        for (int i = 0; i < n; ++i) down.eval_label[i] = lab[i];
    }
}

int main(int argc, char** argv) {
    int party = (argc > 1) ? atoi(argv[1]) : 1;
    int port  = getenv("EMP_PORT") ? atoi(getenv("EMP_PORT")) : 43990;
    const char* peer = getenv("EMP_PEER_IP");
    int tamper = getenv("BRIDGE_TAMPER") ? atoi(getenv("BRIDGE_TAMPER")) : -1;

    NetIO io(party == ALICE ? nullptr : (peer ? peer : "127.0.0.1"), port);
    ThreadPool pool(4);
    AG2PCSession sess(&io, &pool, party);
    using U8 = UInt_T<AG2PCSession::ctx_t, 8>;

    const uint8_t A = 37, B = 91, C = 200;
    const uint8_t want = (uint8_t)((uint8_t)(A + B) ^ C) * 3 + 5;

    U8 a = sess.input<U8>(ALICE, A), b = sess.input<U8>(BOB, B),
       c = sess.input<U8>(ALICE, C);
    U8 y = (a + b) ^ c;
    SecureWires up = sess.export_wires(y);

    SecureWires down = sess.fresh_wires(ALICE, 8);
    auto delta = bridge_open(sess.protocol(), up, down, tamper);
    bridge_install(sess.protocol(), up, down, delta);
    U8 y2 = sess.import_wires<U8>(down);
    U8 z = y2 * U8::constant(sess.ctx(), 3) + U8::constant(sess.ctx(), 5);

    auto got = sess.reveal(z, PUBLIC);
    sess.protocol().flush_cot_check();

    if (party == ALICE) {
        printf("bridged  = %u\n", got ? (unsigned)*got : 0u);
        printf("expected = %u\n", (unsigned)want);
        printf("%s\n", (got && (uint8_t)*got == want) ? "BRIDGE OK" : "BRIDGE MISMATCH");
    }
    return 0;
}
