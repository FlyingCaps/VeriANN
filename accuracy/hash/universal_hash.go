package hash

import (
	"math"
	"math/rand"

	"github.com/ncw/gmp"
	"github.com/sachaservan/vec"
)

type UniversalHash struct {
	Coefficients []*gmp.Int
	Modulus      *gmp.Int
}

const Prime = 18446744073709551557

func NewUniversalHash(dim int) *UniversalHash {
	u := &UniversalHash{Coefficients: make([]*gmp.Int, dim+1)}
	u.Modulus = new(gmp.Int).SetUint64(Prime)
	for i := range u.Coefficients {
		rBytes := make([]byte, 8)
		rand.Read(rBytes)
		u.Coefficients[i] = new(gmp.Int).SetBytes(rBytes)

		for u.Coefficients[i].Cmp(u.Modulus) >= 0 {
			rand.Read(rBytes)
			u.Coefficients[i] = new(gmp.Int).SetBytes(rBytes)
		}
	}
	return u
}

func (u *UniversalHash) Hash(v *vec.Vec) uint64 {
	if v.Size()+1 != len(u.Coefficients) {
		panic("Universal hash size mismatch")
	}
	t := new(gmp.Int)
	s := new(gmp.Int).Set(u.Coefficients[0])
	for i, f := range v.Coords {
		t.SetUint64(math.Float64bits(f))
		s = s.AddMul(u.Coefficients[i+1], t)
	}
	s = s.Mod(s, u.Modulus)
	return s.Uint64()
}
