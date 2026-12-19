import argparse
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from contextlib import ExitStack


def stop(process):
    if process.poll() is None:
        process.terminate()
    process.wait()


def wait_ready(process, port):
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError(f"Server on port {port} exited with status {process.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"Server on port {port} did not start")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["dataset", "prepare", "quicktest"])
    parser.add_argument("--dataset", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--tables", type=int, default=2)
    parser.add_argument("--p", type=int, default=1)
    parser.add_argument("--s", type=int, default=16)
    parser.add_argument("--k", type=int, default=10)
    parser.add_argument("--depth", type=int, default=10)
    parser.add_argument("--proj-mean", type=float, default=240.0)
    parser.add_argument("--proj-std", type=float, default=0.0)
    parser.add_argument("--hnsw-space", choices=["l2", "cosine"], default="l2")
    parser.add_argument("--threads", type=int, default=2)
    parser.add_argument("--port", type=int, default=15500)
    args = parser.parse_args()
    quick = args.mode == "quicktest"
    if not quick and not args.dataset:
        parser.error("--dataset requires a CSV path prefix")
    if args.mode == "prepare" and not args.output:
        parser.error("prepare requires --output")
    if quick and (args.depth < 10 or args.k != 10):
        parser.error("quicktest requires depth >= 10 and k = 10")
    if min(args.tables, args.p, args.s, args.k, args.depth, args.threads) < 1 or args.p * args.s < args.k:
        parser.error("parameters must be positive and p*s >= k")

    build = Path(__file__).resolve().parents[2] / "build-e2e"
    env = dict(os.environ, AG2PC_THREADS=str(args.threads))
    with ExitStack() as stack:
        if args.output:
            work = args.output.resolve()
            work.mkdir(parents=True, exist_ok=True)
            if any(work.iterdir()):
                parser.error("--output must be an empty directory")
        else:
            work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="veriann-")))

        def run(name, *params):
            subprocess.run([build / name, *map(str, params)], cwd=work, env=env, check=True)

        phase1, phase2 = work / "phase1.txt", work / "phase2.txt"
        gc_port = args.port + 1
        peers = ["--client-port-a", args.port, "--client-port-b", args.port + 7, "--gc-port", gc_port]
        if quick:
            run("gen_pir_circuit", args.tables, args.p, args.s, args.k, args.depth, phase1)
            run("gen_topk_circuit", args.p * args.s, args.k, phase2)
            run("quicktest", "--l", args.tables, "--p", args.p, "--s", args.s, "--d", args.depth,
                "--threads", args.threads, "--pir-circuit-phase1", phase1, "--pir-circuit-phase2", phase2,
                "--runner", build / "run_ag2pc_generic", "--server-bin", build / "server", *peers)
            return

        stem = args.dataset.resolve()
        index = work / "index"
        index_args = ["--tables", args.tables, "--hash-size", args.depth, "--bucket-size", args.s, "--index-dir", index]
        run("build_table", "--dataset", stem, *index_args, "--projection-width-mean", args.proj_mean,
            "--projection-width-stddev", args.proj_std, "--hnsw-space", args.hnsw_space)
        run("commit_table", *index_args)
        run("gen_postprocessing_simple", args.p, args.tables, args.s, args.k, args.depth, phase1)
        run("gen_level4", args.p * args.s, args.k, phase2)
        if args.mode == "prepare":
            return
        for party, port in [(1, args.port), (2, args.port + 7)]:
            command = [build / "server", "--party", party, "--client-port", port, "--gc-port", gc_port,
                       "--gc-peer", "127.0.0.1", "--index-dir", index, "--circuit-phase1", phase1,
                       "--circuit-phase2", phase2, "--runner", build / "run_ag2pc_generic",
                       "--work-dir", work / f"server-{party}"]
            server = subprocess.Popen(list(map(str, command)), cwd=work, env=env)
            stack.callback(stop, server)
            wait_ready(server, port)
        run("client", "--dataset", stem, "--tables", args.tables, "--p", args.p, "--s", args.s,
            "--k", args.k, "--depth", args.depth, "--hash-size", args.depth, "--index-dir", index,
            "--proj-mean", args.proj_mean, "--proj-std", args.proj_std,
            "--server-a", f"127.0.0.1:{args.port}", "--server-b", f"127.0.0.1:{args.port + 7}")


if __name__ == "__main__":
    main()
