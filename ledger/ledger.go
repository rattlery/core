// Package ledger reduces the owner and product chains of the log into what a client may trust.
package ledger

import "github.com/rattlery/core/translog"

//nolint:govet // the field order is the contract
type Fact struct {
	Entry  translog.Entry
	Index  int64
	Seal   int64
	Counts int64
	Files  []string
}

type Roles interface {
	Holds(role, keyID string, index int64) bool
}

type Blocks interface {
	Blocked(file string, index int64) bool
}

//nolint:govet // the field order is the contract
type Finding struct {
	Entry string
	Index int64
	Code  string
}

type Lapse struct {
	Tag string `json:"tag"`
	At  int64  `json:"at"`
}

type Claim struct {
	Login string
	Tag   string
	Now   int64
}

type Error struct{ Code string }

func (e *Error) Error() string { return "ledger: " + e.Code }
