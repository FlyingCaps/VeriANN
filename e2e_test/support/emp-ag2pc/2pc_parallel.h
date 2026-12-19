#ifndef EMP_AG2PC_2PC_PARALLEL_H__
#define EMP_AG2PC_2PC_PARALLEL_H__
#include <emp-tool/emp-tool.h>
#include "emp-ag2pc/fpre.h"
#include <omp.h>
#include <vector>
#include <algorithm>
#include <atomic>

namespace emp {

template<typename T>
class C2PC_Parallel { public:
	const static int SSP = 5;
	const block MASK = makeBlock(0x0ULL, 0xFFFFFULL);

	Fpre<T>* fpre = nullptr;
	block * mac = nullptr;
	block * key = nullptr;

	block * preprocess_mac = nullptr;
	block * preprocess_key = nullptr;

	block * sigma_mac = nullptr;
	block * sigma_key = nullptr;

	block * labels = nullptr;

	bool * mask = nullptr;
	BristolFormat * cf;
	T * io;
	int num_ands = 0;
	int party, total_pre;

	int* wire_level = nullptr;
	int max_level = 0;
	std::vector<std::vector<int>> level_gates_all;
	std::vector<int> and_gate_indices;
	std::vector<int> gate_ands_index;

	PRG prg;
	PRP prp;
	block (* GT)[4][2] = nullptr;
	block (* GTK)[4] = nullptr;
	block (* GTM)[4] = nullptr;

	block * ANDS_mac = nullptr;
	block * ANDS_key = nullptr;

	C2PC_Parallel(T * io, int party, BristolFormat * cf) {
		this->party = party;
		this->io = io;
		this->cf = cf;

		for(int i = 0; i < cf->num_gate; ++i) {
			if (cf->gates[4*i+3] == AND_GATE)
				++num_ands;
		}
		cout << cf->n1<<" "<<cf->n2<<" "<<cf->n3<<" "<<num_ands<<"\n";
		total_pre = cf->n1 + cf->n2 + num_ands;
		fpre = new Fpre<T>(io, party, num_ands);

		key = new block[cf->num_wire];
		mac = new block[cf->num_wire];

		preprocess_mac = new block[total_pre];
		preprocess_key = new block[total_pre];

		sigma_mac = new block[num_ands];
		sigma_key = new block[num_ands];

		labels = new block[cf->num_wire];
		mask = new bool[cf->n1 + cf->n2];

		wire_level = new int[cf->num_wire]();
		for(int i = 0; i < cf->num_gate; ++i) {
			int in0  = cf->gates[4*i];
			int in1  = cf->gates[4*i+1];
			int out  = cf->gates[4*i+2];
			int type = cf->gates[4*i+3];
			int lv;
			if(type == NOT_GATE)
				lv = wire_level[in0] + 1;
			else
				lv = std::max(wire_level[in0], wire_level[in1]) + 1;
			wire_level[out] = lv;
			if(lv > max_level) max_level = lv;
		}

		level_gates_all.assign(max_level + 1, {});
		for(int i = 0; i < cf->num_gate; ++i) {
			int out = cf->gates[4*i+2];
			level_gates_all[wire_level[out]].push_back(i);
		}

		and_gate_indices.reserve(num_ands);
		gate_ands_index.assign(cf->num_gate, -1);
		for(int i = 0; i < cf->num_gate; ++i) {
			if(cf->gates[4*i+3] == AND_GATE) {
				gate_ands_index[i] = (int)and_gate_indices.size();
				and_gate_indices.push_back(i);
			}
		}
	}

	~C2PC_Parallel(){
		delete[] key;
		delete[] mac;
		delete[] mask;
		delete[] GT;
		delete[] GTK;
		delete[] GTM;
		delete[] preprocess_mac;
		delete[] preprocess_key;
		delete[] sigma_mac;
		delete[] sigma_key;
		delete[] labels;
		delete[] wire_level;
		delete fpre;
	}

	void function_independent() {
		if(party == ALICE)
			prg.random_block(labels, cf->num_wire);

		fpre->refill();
		ANDS_mac = fpre->MAC_res;
		ANDS_key = fpre->KEY_res;

		if(fpre->party == ALICE) {
			fpre->abit1[0]->send_dot(preprocess_key, total_pre);
			fpre->abit2[0]->recv_dot(preprocess_mac, total_pre);
		} else {
			fpre->abit1[0]->recv_dot(preprocess_mac, total_pre);
			fpre->abit2[0]->send_dot(preprocess_key, total_pre);
		}
		memcpy(key, preprocess_key, (cf->n1+cf->n2)*sizeof(block));
		memcpy(mac, preprocess_mac, (cf->n1+cf->n2)*sizeof(block));
	}

	void function_dependent() {

		{
			int base = cf->n1 + cf->n2;
			#pragma omp parallel for schedule(static)
			for(int a = 0; a < num_ands; ++a) {
				int i = and_gate_indices[a];
				key[cf->gates[4*i+2]] = preprocess_key[base + a];
				mac[cf->gates[4*i+2]] = preprocess_mac[base + a];
			}
		}

		for(int lv = 1; lv <= max_level; ++lv) {
			const auto& gates = level_gates_all[lv];
			int n = (int)gates.size();
			#pragma omp parallel for schedule(static)
			for(int g = 0; g < n; ++g) {
				int i = gates[g];
				int type = cf->gates[4*i+3];
				if(type == XOR_GATE) {
					key[cf->gates[4*i+2]] = key[cf->gates[4*i]] ^ key[cf->gates[4*i+1]];
					mac[cf->gates[4*i+2]] = mac[cf->gates[4*i]] ^ mac[cf->gates[4*i+1]];
					if(party == ALICE)
						labels[cf->gates[4*i+2]] = labels[cf->gates[4*i]] ^ labels[cf->gates[4*i+1]];
				} else if(type == NOT_GATE) {
					if(party == ALICE)
						labels[cf->gates[4*i+2]] = labels[cf->gates[4*i]] ^ fpre->Delta;
					key[cf->gates[4*i+2]] = key[cf->gates[4*i]];
					mac[cf->gates[4*i+2]] = mac[cf->gates[4*i]];
				}

			}
		}

		bool * x1 = new bool[num_ands];
		bool * y1 = new bool[num_ands];
		bool * x2 = new bool[num_ands];
		bool * y2 = new bool[num_ands];

		#pragma omp parallel for schedule(static)
		for(int a = 0; a < num_ands; ++a) {
			int i = and_gate_indices[a];
			x1[a] = getLSB(mac[cf->gates[4*i]]   ^ ANDS_mac[3*a]);
			y1[a] = getLSB(mac[cf->gates[4*i+1]] ^ ANDS_mac[3*a+1]);
		}

		if(party == ALICE) {
			io->send_bool(x1, num_ands);
			io->send_bool(y1, num_ands);
			io->recv_bool(x2, num_ands);
			io->recv_bool(y2, num_ands);
		} else {
			io->recv_bool(x2, num_ands);
			io->recv_bool(y2, num_ands);
			io->send_bool(x1, num_ands);
			io->send_bool(y1, num_ands);
		}
		io->flush();

		#pragma omp parallel for schedule(static)
		for(int a = 0; a < num_ands; ++a) {
			x1[a] = logic_xor(x1[a], x2[a]);
			y1[a] = logic_xor(y1[a], y2[a]);
		}

		#pragma omp parallel for schedule(static)
		for(int a = 0; a < num_ands; ++a) {
			sigma_mac[a] = ANDS_mac[3*a+2];
			sigma_key[a] = ANDS_key[3*a+2];

			if(x1[a]) {
				sigma_mac[a] = sigma_mac[a] ^ ANDS_mac[3*a+1];
				sigma_key[a] = sigma_key[a] ^ ANDS_key[3*a+1];
			}
			if(y1[a]) {
				sigma_mac[a] = sigma_mac[a] ^ ANDS_mac[3*a];
				sigma_key[a] = sigma_key[a] ^ ANDS_key[3*a];
			}
			if(x1[a] && y1[a]) {
				if(party == ALICE)
					sigma_key[a] = sigma_key[a] ^ fpre->ZDelta;
				else
					sigma_mac[a] = sigma_mac[a] ^ fpre->one;
			}
		}

		delete[] fpre->MAC;
		delete[] fpre->KEY;
		fpre->MAC = nullptr;
		fpre->KEY = nullptr;

		GT  = new block[num_ands][4][2];
		GTK = new block[num_ands][4];
		GTM = new block[num_ands][4];

		if(party == ALICE) {
			block (* batch_H)[4][2] = new block[num_ands][4][2];

			#pragma omp parallel for schedule(dynamic, 64)
			for(int a = 0; a < num_ands; ++a) {
				int i = and_gate_indices[a];

				block M[4], K[4];
				M[0] = sigma_mac[a] ^ mac[cf->gates[4*i+2]];
				M[1] = M[0] ^ mac[cf->gates[4*i]];
				M[2] = M[0] ^ mac[cf->gates[4*i+1]];
				M[3] = M[1] ^ mac[cf->gates[4*i+1]];

				K[0] = sigma_key[a] ^ key[cf->gates[4*i+2]];
				K[1] = K[0] ^ key[cf->gates[4*i]];
				K[2] = K[0] ^ key[cf->gates[4*i+1]];
				K[3] = K[1] ^ key[cf->gates[4*i+1]];
				K[3] = K[3] ^ fpre->ZDelta;

				block H[4][2];
				Hash(H, labels[cf->gates[4*i]], labels[cf->gates[4*i+1]], i);
				for(int j = 0; j < 4; ++j) {
					batch_H[a][j][0] = H[j][0] ^ M[j];
					batch_H[a][j][1] = H[j][1] ^ K[j] ^ labels[cf->gates[4*i+2]];
					if(getLSB(M[j]))
						batch_H[a][j][1] = batch_H[a][j][1] ^ fpre->Delta;
				}
			}

			for(int a = 0; a < num_ands; ++a) {
				for(int j = 0; j < 4; ++j) {
					send_partial_block<T, SSP>(io, &batch_H[a][j][0], 1);
					io->send_block(&batch_H[a][j][1], 1);
				}
			}
			delete[] batch_H;

		} else {
			#pragma omp parallel for schedule(dynamic, 64)
			for(int a = 0; a < num_ands; ++a) {
				int i = and_gate_indices[a];

				block M[4], K[4];
				M[0] = sigma_mac[a] ^ mac[cf->gates[4*i+2]];
				M[1] = M[0] ^ mac[cf->gates[4*i]];
				M[2] = M[0] ^ mac[cf->gates[4*i+1]];
				M[3] = M[1] ^ mac[cf->gates[4*i+1]];
				M[3] = M[3] ^ fpre->one;

				K[0] = sigma_key[a] ^ key[cf->gates[4*i+2]];
				K[1] = K[0] ^ key[cf->gates[4*i]];
				K[2] = K[0] ^ key[cf->gates[4*i+1]];
				K[3] = K[1] ^ key[cf->gates[4*i+1]];

				memcpy(GTK[a], K, sizeof(block)*4);
				memcpy(GTM[a], M, sizeof(block)*4);
			}

			for(int a = 0; a < num_ands; ++a) {
				for(int j = 0; j < 4; ++j) {
					recv_partial_block<T, SSP>(io, &GT[a][j][0], 1);
					io->recv_block(&GT[a][j][1], 1);
				}
			}
		}

		delete[] x1;
		delete[] x2;
		delete[] y1;
		delete[] y2;

		block tmp;
		if(party == ALICE) {
			send_partial_block<T, SSP>(io, mac, cf->n1);
			for(int i = cf->n1; i < cf->n1+cf->n2; ++i) {
				recv_partial_block<T, SSP>(io, &tmp, 1);
				block ttt = key[i] ^ fpre->Delta;
				ttt = ttt & MASK;
				block mask_key = key[i] & MASK;
				tmp = tmp & MASK;
				if(cmpBlock(&tmp, &mask_key, 1))
					mask[i] = false;
				else if(cmpBlock(&tmp, &ttt, 1))
					mask[i] = true;
				else cout <<"no match! ALICE\t"<<i<<endl;
			}
		} else {
			for(int i = 0; i < cf->n1; ++i) {
				recv_partial_block<T, SSP>(io, &tmp, 1);
				block ttt = key[i] ^ fpre->Delta;
				ttt = ttt & MASK;
				tmp = tmp & MASK;
				block mask_key = key[i] & MASK;
				if(cmpBlock(&tmp, &mask_key, 1))
					mask[i] = false;
				else if(cmpBlock(&tmp, &ttt, 1))
					mask[i] = true;
				else cout <<"no match! BOB\t"<<i<<endl;
			}
			send_partial_block<T, SSP>(io, mac+cf->n1, cf->n2);
		}
		io->flush();
	}

	void online(const bool * input, bool * output, bool alice_output = false) {
		uint8_t * mask_input = new uint8_t[cf->num_wire];
		memset(mask_input, 0, cf->num_wire);

		if(party == ALICE) {
			block tmp;
			for(int i = cf->n1; i < cf->n1+cf->n2; ++i) {
				mask_input[i] = logic_xor(input[i], getLSB(mac[i]));
				mask_input[i] = logic_xor(mask_input[i], mask[i]);
			}
			io->recv_data(mask_input, cf->n1);
			io->send_data(mask_input+cf->n1, cf->n2);
			for(int i = 0; i < cf->n1 + cf->n2; ++i) {
				tmp = labels[i];
				if(mask_input[i]) tmp = tmp ^ fpre->Delta;
				io->send_block(&tmp, 1);
			}
			send_partial_block<T, SSP>(io, mac+cf->num_wire - cf->n3, cf->n3);
		} else {
			for(int i = 0; i < cf->n1; ++i) {
				mask_input[i] = logic_xor(input[i], getLSB(mac[i]));
				mask_input[i] = logic_xor(mask_input[i], mask[i]);
			}
			io->send_data(mask_input, cf->n1);
			io->recv_data(mask_input+cf->n1, cf->n2);
			io->recv_block(labels, cf->n1 + cf->n2);
		}

		if(party == BOB) {
			std::atomic<int> mismatches{0};
			for(int lv = 1; lv <= max_level; ++lv) {
				const auto& gates = level_gates_all[lv];
				int n = (int)gates.size();
				#pragma omp parallel for schedule(static)
				for(int g = 0; g < n; ++g) {
					int i = gates[g];
					int type = cf->gates[4*i+3];
					int out  = cf->gates[4*i+2];
					if(type == XOR_GATE) {
						labels[out] = labels[cf->gates[4*i]] ^ labels[cf->gates[4*i+1]];
						mask_input[out] = logic_xor(mask_input[cf->gates[4*i]], mask_input[cf->gates[4*i+1]]);
					} else if(type == NOT_GATE) {
						labels[out] = labels[cf->gates[4*i]];
						mask_input[out] = !mask_input[cf->gates[4*i]];
					} else {
						int ands = gate_ands_index[i];
						int index = 2*mask_input[cf->gates[4*i]] + mask_input[cf->gates[4*i+1]];
						block H[2];
						Hash(H, labels[cf->gates[4*i]], labels[cf->gates[4*i+1]], i, index);
						block g0 = GT[ands][index][0] ^ H[0];
						block g1 = GT[ands][index][1] ^ H[1];

						block ttt = GTK[ands][index] ^ fpre->Delta;
						ttt = ttt & MASK;
						block gk = GTK[ands][index] & MASK;
						block g0m = g0 & MASK;

						uint8_t mi;
						if(cmpBlock(&g0m, &gk, 1))
							mi = 0;
						else if(cmpBlock(&g0m, &ttt, 1))
							mi = 1;
						else { mi = 0; mismatches.fetch_add(1, std::memory_order_relaxed); }

						mask_input[out] = logic_xor(mi, getLSB(GTM[ands][index]));
						labels[out] = g1 ^ GTM[ands][index];
					}
				}
			}
			if(mismatches.load() != 0)
				cout << mismatches.load() << " AND-gate label mismatches!" << endl;
		}

		if(party == BOB) {
			bool * o = new bool[cf->n3];
			for(int i = 0; i < cf->n3; ++i) {
				block tmp;
				recv_partial_block<T, SSP>(io, &tmp, 1);
				tmp = tmp & MASK;

				block ttt = key[cf->num_wire - cf->n3 + i] ^ fpre->Delta;
				ttt = ttt & MASK;
				key[cf->num_wire - cf->n3 + i] = key[cf->num_wire - cf->n3 + i] & MASK;

				if(cmpBlock(&tmp, &key[cf->num_wire - cf->n3 + i], 1))
					o[i] = false;
				else if(cmpBlock(&tmp, &ttt, 1))
					o[i] = true;
				else cout <<"no match output label!"<<endl;
			}
			for(int i = 0; i < cf->n3; ++i) {
				output[i] = logic_xor(o[i], mask_input[cf->num_wire - cf->n3 + i]);
				output[i] = logic_xor(output[i], getLSB(mac[cf->num_wire - cf->n3 + i]));
			}
			delete[] o;
			if(alice_output) {
				send_partial_block<T, SSP>(io, mac+cf->num_wire - cf->n3, cf->n3);
				send_partial_block<T, SSP>(io, labels+cf->num_wire - cf->n3, cf->n3);
				io->send_data(mask_input + cf->num_wire - cf->n3, cf->n3);
				io->flush();
			}
		} else {
			if(alice_output) {
				block * tmp_mac = new block[cf->n3];
				block * tmp_label = new block[cf->n3];
				bool * tmp_mask_input = new bool[cf->n3];
				recv_partial_block<T, SSP>(io, tmp_mac, cf->n3);
				recv_partial_block<T, SSP>(io, tmp_label, cf->n3);
				io->recv_data(tmp_mask_input, cf->n3);
				io->flush();
				for(int i = 0; i < cf->n3; ++i) {
					block tmp = tmp_mac[i];
					tmp = tmp & MASK;

					block ttt = key[cf->num_wire - cf->n3 + i] ^ fpre->Delta;
					ttt = ttt & MASK;
					key[cf->num_wire - cf->n3 + i] = key[cf->num_wire - cf->n3 + i] & MASK;

					if(cmpBlock(&tmp, &key[cf->num_wire - cf->n3 + i], 1))
						output[i] = false;
					else if(cmpBlock(&tmp, &ttt, 1))
						output[i] = true;
					else cout <<"no match output label!"<<endl;

					block mask_label = tmp_label[i];
					if(tmp_mask_input[i])
						mask_label = mask_label ^ fpre->Delta;
					mask_label = mask_label & MASK;
					block masked_labels = labels[cf->num_wire - cf->n3 + i] & MASK;
					if(!cmpBlock(&mask_label, &masked_labels, 1))
						cout <<"no match output label2!"<<endl;

					output[i] = logic_xor(output[i], tmp_mask_input[i]);
					output[i] = logic_xor(output[i], getLSB(mac[cf->num_wire - cf->n3 + i]));
				}
				delete[] tmp_mac;
				delete[] tmp_label;
				delete[] tmp_mask_input;
			}
		}
		delete[] mask_input;
	}

	void Hash(block H[4][2], const block & a, const block & b, uint64_t i) {
		block A[2], B[2];
		A[0] = a; A[1] = a ^ fpre->Delta;
		B[0] = b; B[1] = b ^ fpre->Delta;
		A[0] = sigma(A[0]);
		A[1] = sigma(A[1]);
		B[0] = sigma(sigma(B[0]));
		B[1] = sigma(sigma(B[1]));

		H[0][1] = H[0][0] = A[0] ^ B[0];
		H[1][1] = H[1][0] = A[0] ^ B[1];
		H[2][1] = H[2][0] = A[1] ^ B[0];
		H[3][1] = H[3][0] = A[1] ^ B[1];
		for(uint64_t j = 0; j < 4; ++j) {
			H[j][0] = H[j][0] ^ makeBlock(4*i+j, 0);
			H[j][1] = H[j][1] ^ makeBlock(4*i+j, 1);
		}
		prp.permute_block((block *)H, 8);
	}

	void Hash(block H[2], block a, block b, uint64_t i, uint64_t row) {
		a = sigma(a);
		b = sigma(sigma(b));
		H[0] = H[1] = a ^ b;
		H[0] = H[0] ^ makeBlock(4*i+row, 0);
		H[1] = H[1] ^ makeBlock(4*i+row, 1);
		prp.permute_block((block *)H, 2);
	}

	bool logic_xor(bool a, bool b) {
		return a != b;
	}
};

}
#endif
