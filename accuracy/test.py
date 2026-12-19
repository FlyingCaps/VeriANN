import argparse
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", required=True, type=Path)
    parser.add_argument("--hash-size", required=True, type=int)
    parser.add_argument("--width", required=True, type=float)
    parser.add_argument("--hnsw-space", required=True, choices=["l2", "cosine"])
    parser.add_argument("--tables", nargs="+", type=int, default=[4, 8, 16, 32])
    parser.add_argument("--probes", default="1,2,4,8")
    parser.add_argument("--buckets", default="32,64,128")
    parser.add_argument("--k", default="1")
    args = parser.parse_args()
    binary = Path(__file__).resolve().parents[1] / "build-e2e/accuracy_topk"
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    with Path(f"test_results_summary_{stamp}.txt").open("x") as report:
        for tables in args.tables:
            with tempfile.TemporaryDirectory(prefix="veriann-index-") as cache:
                command = [binary, "--dataset", args.dataset.resolve(), "--indexdir", cache,
                           "--tables", str(tables), "--probes", args.probes, "--bucketsize", args.buckets,
                           "--k", args.k, "--hashsize", str(args.hash_size), "--projectionwidthmean", str(args.width),
                           "--projectionwidthstddev", "0", "--hnswspace", args.hnsw_space,
                           "--aggregation", "alg1", "--metric", "cann"]
                print(*command, file=report, flush=True)
                subprocess.run(command, stdout=report, check=True)
        print(report.name)


if __name__ == "__main__":
    main()
