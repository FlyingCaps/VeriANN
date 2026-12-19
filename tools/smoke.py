import os
import subprocess
import sys
import tempfile
from pathlib import Path


def main():
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "build/veriann_pir_ag2pc").resolve()
    env = os.environ.copy()
    env.setdefault("OMP_NUM_THREADS", "2")
    env.setdefault("EMP_PORT", "24601")
    env["EMP_PEER_IP"] = "127.0.0.1"
    with tempfile.TemporaryFile(mode="w+") as log:
        server = subprocess.Popen([binary, "1", "--full-build"], env=env, stdout=log, stderr=log)
        try:
            peer = subprocess.run([binary, "2", "--full-build"], env=env, timeout=180)
            peer.check_returncode()
            status = server.wait(timeout=30)
        finally:
            if server.poll() is None:
                server.kill()
            server.wait()
            log.seek(0)
            output = log.read()
            print(output, end="")
    if status or "RESULT: GOOD!" not in output:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
