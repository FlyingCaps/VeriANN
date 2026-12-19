package pir

import "strings"

func PushU32(bits *[]byte, v uint32) {
	for b := 0; b < 32; b++ {
		*bits = append(*bits, byte((v>>uint(b))&1))
	}
}

func PushByte(bits *[]byte, v byte) {
	for b := 0; b < 8; b++ {
		*bits = append(*bits, (v>>uint(b))&1)
	}
}

func PushBytes(bits *[]byte, data []byte) {
	for _, b := range data {
		for k := 0; k < 8; k++ {
			*bits = append(*bits, (b>>uint(k))&1)
		}
	}
}

func UnpackU32(bits []byte, offset int) uint32 {
	var v uint32
	for i := 0; i < 32 && offset+i < len(bits); i++ {
		if bits[offset+i] != 0 {
			v |= 1 << uint(i)
		}
	}
	return v
}

func UnpackByte(bits []byte, offset int) byte {
	var v byte
	for i := 0; i < 8 && offset+i < len(bits); i++ {
		if bits[offset+i] != 0 {
			v |= 1 << uint(i)
		}
	}
	return v
}

func ParseBits(s string) []byte {
	parts := strings.Fields(s)
	bits := make([]byte, len(parts))
	for i, p := range parts {
		if p == "1" {
			bits[i] = 1
		}
	}
	return bits
}

func BuildPhase1Alice(
	shares []*AnswerShare,
	kAShares [][16]byte,
	stateA [16]byte,
	outMaskIds []uint32,
	outMaskFreqs []byte,
	aliceHashMask [32]byte,
	aliceStateMask [16]byte,
) []byte {
	var bits []byte
	for _, sh := range shares {
		PushBytes(&bits, sh.Ciphertext)
		PushU32(&bits, sh.Idx)
		PushBytes(&bits, sh.Path)
		for _, d := range sh.Dir {
			if d {
				bits = append(bits, 1)
			} else {
				bits = append(bits, 0)
			}
		}
	}
	for t := range kAShares {
		PushBytes(&bits, kAShares[t][:])
	}
	PushBytes(&bits, stateA[:])
	for _, v := range outMaskIds {
		PushU32(&bits, v)
	}
	for _, v := range outMaskFreqs {
		PushByte(&bits, v)
	}
	PushBytes(&bits, aliceHashMask[:])
	PushBytes(&bits, aliceStateMask[:])
	return bits
}

func BuildPhase1Bob(
	shares []*AnswerShare,
	kBShares [][16]byte,
	stateB [16]byte,
) []byte {
	var bits []byte
	for _, sh := range shares {
		PushBytes(&bits, sh.Ciphertext)
		PushU32(&bits, sh.Idx)
		PushBytes(&bits, sh.Path)
		for _, d := range sh.Dir {
			if d {
				bits = append(bits, 1)
			} else {
				bits = append(bits, 0)
			}
		}
	}
	for t := range kBShares {
		PushBytes(&bits, kBShares[t][:])
	}
	PushBytes(&bits, stateB[:])
	return bits
}

func BuildPhase2Alice(
	outMaskIds []uint32,
	outMaskFreqs []byte,
	aliceHashMask [32]byte,
	aliceStateMask [16]byte,
	outMaskTopkIds []uint32,
	outMaskTopkHash [32]byte,
) []byte {
	var bits []byte
	for _, v := range outMaskIds {
		PushU32(&bits, v)
	}
	for _, v := range outMaskFreqs {
		PushByte(&bits, v)
	}
	PushBytes(&bits, aliceHashMask[:])
	PushBytes(&bits, aliceStateMask[:])
	for _, v := range outMaskTopkIds {
		PushU32(&bits, v)
	}
	PushBytes(&bits, outMaskTopkHash[:])
	return bits
}
