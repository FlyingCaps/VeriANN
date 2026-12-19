package hash

import (
	"github.com/sachaservan/vec"
)

type Hash interface {
	Hash(*vec.Vec) uint64

	MultiHash(*vec.Vec, int) []uint64

	MultiHashStatic(*vec.Vec, int) []uint64
}
