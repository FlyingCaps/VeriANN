# Third-party code

- The Go accuracy harness, including the LSH and dataset code, adapts [private-ann](https://github.com/sachaservan/private-ann). Its MIT notice is in `Perco.txt`.
- The C++ headers in `accuracy/hnswlib` are from [hnswlib](https://github.com/nmslib/hnswlib) with local changes. See `hnswlib.txt`. CPU feature detection credits [Mysticial/FeatureDetector](https://github.com/Mysticial/FeatureDetector).
- The headers in `support/emp-ag2pc` adapt [emp-ag2pc](https://github.com/emp-toolkit/emp-ag2pc) for the benchmark. The local snapshot includes changes to execution, preprocessing and profiling. See `EMP.txt` and `Apache-2.0.txt`.
- The earlier Bristol circuit harness includes two modified EMP headers in `e2e_test/support`. Its upstream MIT notice is in `EMP-legacy.txt`.
- CMake fetches [emp-tool](https://github.com/emp-toolkit/emp-tool), [emp-ot](https://github.com/emp-toolkit/emp-ot), [emp-sh2pc](https://github.com/emp-toolkit/emp-sh2pc), and [dpf-cpp](https://github.com/dkales/dpf-cpp) at the commits recorded in `CMakeLists.txt`. Their source distributions include their licenses.
