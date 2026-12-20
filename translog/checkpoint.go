package translog

import (
	"github.com/rattlery/core/hybrid"
)

//nolint:govet // the field order is the contract
type KeyRange struct {
	Key      hybrid.PublicKey
	From, To int64
	Start    *Start
}

type Start struct {
	Note    string
	Version int64
	Until   int64
}

type Witnesses struct {
	Keys     map[string][]KeyRange
	Required int
}

//nolint:govet // the field order is the contract
type Checkpoint struct {
	Size   int64
	Root   [32]byte
	Cosign map[string]int64
}

//nolint:govet // the field order is the contract
type Head struct {
	Length int64
	Hash   string
}
