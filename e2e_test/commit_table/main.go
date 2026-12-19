package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"

	"github.com/alexflint/go-arg"
)

type BucketCommit struct {
	Ciphertext []byte
	Proof      []byte
	Dir        []bool
	LeafHash   [32]byte
}

type CommitMeta struct {
	Tables   int    `json:"tables"`
	HashSize int    `json:"hash_size"`
	BucketSz int    `json:"bucket_size"`
	Seed     int64  `json:"seed"`
	Root     string `json:"global_root_hex"`
}

func main() {
	var args struct {
		Tables   int    `arg:"--tables"      default:"10"`
		HashSize int    `arg:"--hash-size"   default:"17"`
		BucketSz int    `arg:"--bucket-size" default:"64"`
		Seed     int64  `arg:"--seed"        default:"42"`
		IndexDir string `arg:"--index-dir"   default:".veriann-cache"`
	}
	arg.MustParse(&args)

	if args.HashSize > 24 {
		panic("HashSize > 24 not supported")
	}
	D := args.HashSize
	N := 1 << D
	s := args.BucketSz
	rng := rand.New(rand.NewSource(args.Seed))

	keysA := make([][16]byte, args.Tables)
	keysB := make([][16]byte, args.Tables)
	tableRoots := make([][32]byte, args.Tables)

	for t := 0; t < args.Tables; t++ {

		var K [16]byte
		randBytes(rng, K[:])
		randBytes(rng, keysA[t][:])
		for j := range keysB[t] {
			keysB[t][j] = keysA[t][j] ^ K[j]
		}

		inPath := fmt.Sprintf("%s/padded_table_%d.gob", args.IndexDir, t)
		f, err := os.Open(inPath)
		if err != nil {
			panic(fmt.Sprintf("table %d: %v (run build_table first)", t, err))
		}
		var padded map[uint64][]uint32
		if err := gob.NewDecoder(f).Decode(&padded); err != nil {
			f.Close(); panic(err)
		}
		f.Close()
		if len(padded) != N {
			panic(fmt.Sprintf("table %d: expected %d buckets, got %d", t, N, len(padded)))
		}

		commits := make([]BucketCommit, N)
		leaves := make([][32]byte, N)

		for h := 0; h < N; h++ {
			ids := padded[uint64(h)]
			bc := &commits[h]

			plain := make([]byte, s*4)
			for j, id := range ids {
				binary.LittleEndian.PutUint32(plain[j*4:], id)
			}

			var iv [16]byte
			binary.LittleEndian.PutUint64(iv[:8], uint64(h))

			bc.Ciphertext = aesCTR(K, iv, plain)

			var hLE4 [4]byte
			binary.LittleEndian.PutUint32(hLE4[:], uint32(h))
			leafIn := make([]byte, 0, 4+len(plain)+16)
			leafIn = append(leafIn, hLE4[:]...)
			leafIn = append(leafIn, plain...)
			leafIn = append(leafIn, K[:]...)
			commits[h].LeafHash = sha3_256(leafIn)
			leaves[h] = commits[h].LeafHash
		}

		tree := make([][][32]byte, D+1)
		tree[0] = leaves
		for layer := 1; layer <= D; layer++ {
			prev := tree[layer-1]
			cur := make([][32]byte, len(prev)/2)
			for i := range cur {
				var concat [64]byte
				copy(concat[:32], prev[2*i][:])
				copy(concat[32:], prev[2*i+1][:])
				cur[i] = sha3_256(concat[:])
			}
			tree[layer] = cur
		}
		tableRoots[t] = tree[D][0]
		fmt.Printf("Table %d: root=%x\n", t, tableRoots[t])

		for h := 0; h < N; h++ {
			bc := &commits[h]
			bc.Proof = make([]byte, D*32)
			bc.Dir = make([]bool, D)
			for layer := 0; layer < D; layer++ {
				idx := h >> layer
				sib := idx ^ 1
				copy(bc.Proof[layer*32:], tree[layer][sib][:])
				bc.Dir[layer] = (idx & 1) == 1
			}
		}

		outPath := fmt.Sprintf("%s/committed_table_%d.gob", args.IndexDir, t)
		out, err := os.Create(outPath)
		if err != nil {
			panic(err)
		}
		if err := gob.NewEncoder(out).Encode(commits); err != nil {
			out.Close(); panic(err)
		}
		out.Close()
		fmt.Printf("Table %d: saved %d buckets → %s\n", t, N, outPath)
	}

	saveGob(fmt.Sprintf("%s/table_keys_A.gob", args.IndexDir), keysA)
	saveGob(fmt.Sprintf("%s/table_keys_B.gob", args.IndexDir), keysB)

	var globalIn []byte
	for t := 0; t < args.Tables; t++ {
		globalIn = append(globalIn, tableRoots[t][:]...)
	}
	globalRoot := sha3_256(globalIn)
	os.WriteFile(fmt.Sprintf("%s/merkle_root.bin", args.IndexDir), globalRoot[:], 0600)

	meta := CommitMeta{args.Tables, D, s, args.Seed, fmt.Sprintf("%x", globalRoot)}
	b, _ := json.MarshalIndent(meta, "", "  ")
	os.WriteFile(fmt.Sprintf("%s/commit_meta.json", args.IndexDir), b, 0600)

	fmt.Printf("Global root: %x\nDone.\n", globalRoot)
}

func saveGob(path string, v any) {
	f, err := os.Create(path)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	if err := gob.NewEncoder(f).Encode(v); err != nil {
		panic(err)
	}
}

func aesCTR(key [16]byte, iv [16]byte, src []byte) []byte {
	ctr := iv
	hi := binary.BigEndian.Uint64(ctr[8:16])
	hi += 77777
	binary.BigEndian.PutUint64(ctr[8:16], hi)
	block, _ := aes.NewCipher(key[:])
	dst := make([]byte, len(src))
	cipher.NewCTR(block, ctr[:]).XORKeyStream(dst, src)
	return dst
}

func randBytes(rng *rand.Rand, dst []byte) {
	for i := range dst {
		dst[i] = byte(rng.Intn(256))
	}
}
