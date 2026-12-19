# VeriANN tests

Artifact for *VeriANN: Secure and Efficient Outsourcing of ANN Search with End-to-End Verifiability*. The original evaluation covers SIFT, MS-MARCO-Sub, and MS-MARCO.

| Entry point | What it tests |
| --- | --- |
| [accuracy](accuracy/) | LSH retrieval quality on dataset vectors |
| [client](e2e_test/e2e/client/) | Queries a committed dataset index and verifies both AuthGC phases. The client supplies XOR shares of the selected rows to simulate PIR. |
| [quicktest](e2e_test/e2e/quicktest/) | Runs DPF-PIR and both AuthGC phases on tables generated from a seed |

## Build

On x86-64 Linux with AES-NI, PCLMUL and AVX2, install Go 1.22+, a C++17 compiler, CMake 3.20+, Git, xxd, Python 3, and the OpenSSL and GMP development headers. Run all commands from the repository root.

```sh
bash tools/build-e2e.sh
```

## 1. Accuracy

Set `SIFT` to your CSV prefix. The harness reads `<prefix>_train.csv`, `<prefix>_test.csv`, and `<prefix>_neighbors.csv`. Each row contains one vector or one query's zero-based neighbor IDs. The sweep varies tables, probes, and bucket sizes and writes a timestamped text report. See [dataset parameters](dataset_parameters.txt) for the submitted configurations.

```sh
SIFT=/path/to/sift_1m/sift
python3 accuracy/test.py --dataset "$SIFT" --hash-size 18 --width 240 --hnsw-space l2
```

## 2. Query a real dataset

This small loopback example builds and commits an index, generates circuits, starts both servers, and queries the first test vector. Both verification phases should print `VERIFIED`.

```sh
python3 e2e_test/e2e/run.py dataset --dataset "$SIFT" --tables 2 --p 1 --s 4 --k 1 --depth 4
```

For three hosts, use `prepare` in place of `dataset` with `--output prepared`. Keep the CSVs and prepared index on the client, and copy the circuits and runner to the servers. [Deployment commands](e2e_test/DEPLOY.md)

## 3. Simulate an index

This test generates the index and query locally, fixes top-k at 10, and reports both verification results and online/offline timings.

```sh
python3 e2e_test/e2e/run.py quicktest --tables 1 --p 1 --s 16 --depth 10
```

The [C++ measurement drivers](src/) include the paper's authenticated-ranking circuit, gate census, and module bridge. With CMake 3.25+ and a C++20 compiler, run `cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j2 && python3 tools/smoke.py` for the synthetic two-server benchmark.

[MIT license](LICENSE) · [Third-party notices](licenses/NOTICE.md)
