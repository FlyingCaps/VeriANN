#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cmake -S "$root/e2e_test" -B "$root/build-e2e" -DCMAKE_BUILD_TYPE=Release
cmake --build "$root/build-e2e" -j "${JOBS:-2}"
export CGO_CXXFLAGS_ALLOW='-maes|-mpclmul'
cd "$root/e2e_test"
for target in build_table commit_table e2e/client e2e/server e2e/quicktest; do
    go build -o "$root/build-e2e/${target##*/}" "./$target"
done
cd "$root/accuracy"
go build -o "$root/build-e2e/accuracy_topk" .
