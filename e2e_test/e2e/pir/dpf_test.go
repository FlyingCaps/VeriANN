package pir

import "testing"

func TestDPFCorrectness(t *testing.T) {
	const logn = 10
	const alpha = 42

	keyA, keyB := DPFGen(alpha, logn)
	if len(keyA) != DPFKeySize(logn) {
		t.Fatalf("keyA size %d != expected %d", len(keyA), DPFKeySize(logn))
	}

	evalA := DPFEvalFull8(keyA, logn)
	evalB := DPFEvalFull8(keyB, logn)
	if len(evalA) != DPFEvalSize(logn) {
		t.Fatalf("evalA size %d != expected %d", len(evalA), DPFEvalSize(logn))
	}

	for i := range evalA {
		x := evalA[i] ^ evalB[i]
		var want byte
		if i == alpha/8 {
			want = 1 << (alpha % 8)
		}
		if x != want {
			t.Errorf("byte %d: XOR=%08b want=%08b", i, x, want)
		}
	}
}
