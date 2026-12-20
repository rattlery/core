package translog

import (
	"github.com/rattlery/core/canon"
	"github.com/rattlery/core/hybrid"
)

//nolint:govet // the field order is the contract
type Entry struct {
	kind     string
	by       string
	evidence string
	prev     string
	time     int64
	carried  *int64
	fields   []canon.Member
}

//nolint:govet,recvcheck // the field order is the contract, Verify records the role
type Statement struct {
	value    canon.Value
	key      string
	sig      []byte
	bundle   string
	pub      hybrid.PublicKey
	role     Role
	verified bool
}

//nolint:govet // the field order is the contract
type Parts struct {
	Issuer       string
	OwnerID      uint64
	RepositoryID uint64
	Workflow     string
	Ref          string
	Trigger      string
	SignedAt     int64
}

//nolint:govet // the field order is the contract
type Publisher struct {
	Key string
	CI  *Parts
}
