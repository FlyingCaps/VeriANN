# Three-host dataset test

Build the artifact on each host. On the client, prepare an empty output directory using the same CSV prefix as the accuracy test.

```sh
python3 e2e_test/e2e/run.py prepare --dataset "$SIFT" --tables 2 --p 1 --s 4 --k 1 --depth 4 --output prepared
```

Copy `prepared/phase1.txt` and `prepared/phase2.txt` to the same relative paths on both servers. Run the following command on each server with `PARTY=1` or `PARTY=2` and `PEER` set to the other server's address. Use port 15500 for party 1 and 15507 for party 2. Both servers use the same GC base port and must be able to reach each other.

```sh
build-e2e/server --party "$PARTY" --gc-peer "$PEER" --gc-port 15501 --client-port "$PORT" \
  --circuit-phase1 prepared/phase1.txt --circuit-phase2 prepared/phase2.txt \
  --runner "$PWD/build-e2e/run_ag2pc_generic" --work-dir "$PWD/build-e2e/work-$PARTY"
```

Run the client with the two server addresses. The hash width, seed, and table parameters must match the prepared index.

```sh
build-e2e/client --server-a "$SERVER_A:15500" --server-b "$SERVER_B:15507" \
  --dataset "$SIFT" --index-dir prepared/index --tables 2 --p 1 --s 4 --k 1 \
  --depth 4 --hash-size 4 --proj-mean 240 --proj-std 0
```
