import os
import sys
import numpy as np


def main():
    out_dir = sys.argv[1] if len(sys.argv) > 1 else "datasets/synth"
    prefix  = sys.argv[2] if len(sys.argv) > 2 else "synth"
    n_train = int(sys.argv[3]) if len(sys.argv) > 3 else 10000
    n_test  = int(sys.argv[4]) if len(sys.argv) > 4 else 100
    dim     = int(sys.argv[5]) if len(sys.argv) > 5 else 128
    k_nn    = int(sys.argv[6]) if len(sys.argv) > 6 else 100
    seed    = 42

    os.makedirs(out_dir, exist_ok=True)
    rng = np.random.default_rng(seed)

    train = rng.integers(0, 256, size=(n_train, dim)).astype(np.float64)
    test  = rng.integers(0, 256, size=(n_test,  dim)).astype(np.float64)

    neighbors = np.empty((n_test, k_nn), dtype=np.int64)
    for i in range(n_test):
        d = np.linalg.norm(train - test[i], axis=1)
        neighbors[i] = np.argpartition(d, k_nn)[:k_nn][np.argsort(d[np.argpartition(d, k_nn)[:k_nn]])]

    np.savetxt(os.path.join(out_dir, f"{prefix}_train.csv"),     train,     delimiter=",", fmt="%g")
    np.savetxt(os.path.join(out_dir, f"{prefix}_test.csv"),      test,      delimiter=",", fmt="%g")
    np.savetxt(os.path.join(out_dir, f"{prefix}_neighbors.csv"), neighbors, delimiter=",", fmt="%d")

    print(f"wrote train={train.shape} test={test.shape} neighbors={neighbors.shape} to {out_dir}/")


if __name__ == "__main__":
    main()
