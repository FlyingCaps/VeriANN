#include <emp-tool/emp-tool.h>
#include <emp-ag2pc/emp-ag2pc.h>
#include <emp-ag2pc/2pc_parallel.h>
#include <fstream>
#include <vector>
#include <cstring>
#include <cstdlib>
#include <unistd.h>
#include <sys/stat.h>
#include <omp.h>
using namespace std;
using namespace emp;

static bool file_exists_local(const string& path) {
    struct stat st;
    return stat(path.c_str(), &st) == 0;
}
static void touch_file(const string& path) {
    ofstream f(path);
    f << "1\n";
}

static vector<bool> load_bits(const string& filename) {
    vector<bool> bits;
    ifstream file(filename);
    if (!file.is_open()) { cerr << "Failed to open: " << filename << endl; return bits; }
    int v;
    while (file >> v) bits.push_back(v != 0);
    return bits;
}

template<typename TwoPC>
static int run_protocol(NetIO* io, int party, BristolFormat* cf,
                        const string& alice_input, const string& bob_input,
                        const string& output_file, const string& release_base) {
    auto t_offline_start = clock_start();

    auto t1 = clock_start();
    TwoPC twopc(io, party, cf);
    io->flush();
    cerr << "one time:\t" << party << "\t" << time_from(t1) << " us" << endl;

    t1 = clock_start();
    twopc.function_independent();
    io->flush();
    cerr << "func independent:\t" << party << "\t" << time_from(t1) << " us" << endl;

    t1 = clock_start();
    twopc.function_dependent();
    io->flush();
    cerr << "func dependent:\t" << party << "\t" << time_from(t1) << " us" << endl;

    cerr << "offline total:\t" << party << "\t" << time_from(t_offline_start) << " us" << endl;
    long comm_after_offline = io->counter;
    cerr << "comm_fpre_side:\t" << party << "\t" << twopc.fpre->bandwidth() << " bytes (separate sockets, NOT counted by io->counter)" << endl;

    bool *in  = new bool[cf->n1 + cf->n2];
    bool *out = new bool[cf->n3];
    memset(in, false, cf->n1 + cf->n2);
    memset(out, false, cf->n3);

    if (party == ALICE) {
        vector<bool> bb = load_bits(bob_input);
        int count = min((int)bb.size(), cf->n2);
        for (int i = 0; i < count; ++i) in[cf->n1 + i] = bb[i];
    } else {
        vector<bool> ab = load_bits(alice_input);
        int count = min((int)ab.size(), cf->n1);
        for (int i = 0; i < count; ++i) in[i] = ab[i];
    }

    if (!release_base.empty()) {
        string party_name = (party == ALICE) ? "alice" : "bob";
        string ready_file = release_base + "." + party_name + ".ready";
        string go_file    = release_base + ".go";
        touch_file(ready_file);
        cerr << "barrier: wrote " << ready_file << ", waiting for " << go_file << endl;
        while (!file_exists_local(go_file)) usleep(20000);
        cerr << "barrier: go signal received" << endl;
    }

    auto t_online_start = clock_start();
    twopc.online(in, out, true);
    cerr << "online:\t" << party << "\t" << time_from(t_online_start) << " us" << endl;

    {
        ofstream of(output_file);
        for (int i = 0; i < cf->n3; ++i) {
            if (i > 0) of << " ";
            of << (out[i] ? 1 : 0);
        }
        of << "\n";
        of.close();
        cerr << "Wrote " << cf->n3 << " output bits to " << output_file << endl;
    }

    cerr << "comm_offline:\t" << party << "\t" << comm_after_offline << " bytes" << endl;
    cerr << "comm_online:\t"  << party << "\t" << (io->counter - comm_after_offline) << " bytes" << endl;

    delete[] in;
    delete[] out;
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 7) {
        cerr << "Usage: " << argv[0]
             << " <party> <port> <circuit_file> <alice_input> <bob_input> <output_bits_file> [release_base] [peer_ip]\n"
             << "Env: AG2PC_THREADS=N   (N>1 enables parallel C2PC, default 1)" << endl;
        return 1;
    }

    int party, port;
    parse_party_and_port(argv, &party, &port);
    string circuit_file = argv[3];
    string alice_input  = argv[4];
    string bob_input    = argv[5];
    string output_file  = argv[6];
    string release_base = (argc >= 8) ? string(argv[7]) : string();
    string peer_ip      = (argc >= 9) ? string(argv[8]) : "127.0.0.1";

    int num_threads = 1;
    if (const char* env = getenv("AG2PC_THREADS"); env && *env) {
        num_threads = atoi(env);
        if (num_threads < 1) num_threads = 1;
    }

    const char* IP = peer_ip.c_str();
    NetIO* io = new NetIO(party == ALICE ? nullptr : IP, port);
    io->set_nodelay();

    BristolFormat cf(circuit_file.c_str());
    cerr << "Loaded " << circuit_file
         << " n1=" << cf.n1 << " n2=" << cf.n2 << " n3=" << cf.n3
         << " gates=" << cf.num_gate
         << "  mode=" << (num_threads > 1 ? "parallel" : "sequential")
         << " threads=" << num_threads << endl;

    int rc;
    if (num_threads > 1) {
        omp_set_num_threads(num_threads);
        rc = run_protocol<C2PC_Parallel<NetIO>>(io, party, &cf,
                alice_input, bob_input, output_file, release_base);
    } else {
        rc = run_protocol<C2PC<NetIO>>(io, party, &cf,
                alice_input, bob_input, output_file, release_base);
    }

    delete io;
    return rc;
}
