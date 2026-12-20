// Package trust implements the chain of trust: root, roles, trust.json, the state file and the update walk.
//
//nolint:revive // the contract names six public structs
package trust

import (
	"errors"

	"github.com/rattlery/core/hybrid"
	"github.com/rattlery/core/translog"
	"github.com/rattlery/core/trust/internal/fault"
	"github.com/rattlery/core/trust/role"
)

//nolint:govet // the field order is the contract
type State struct {
	Built       int64
	Checkpoint  *translog.Checkpoint
	Cosigned    int64
	CosignTime  int64
	Epoch       int64
	Expires     int64
	Fresh       int64
	Root        []byte
	Start       string
	Status      []byte
	Targets     int64
	Trust       []byte
	Version     int64
	targetsFile []byte //nolint:unused // filled by Update
}

type Signature = role.Signature

//nolint:govet // the field order is the contract
type Root struct {
	Version int64
	RootKey []byte
	HubKey  []byte
}

type Start struct {
	Note     string
	Version  int64
	Until    int64
	HasUntil bool
}

//nolint:govet // the field order is the contract
type Trust struct {
	Epoch     int64
	Hub       []translog.KeyRange
	Operator  []translog.KeyRange
	Release   []translog.KeyRange
	Witnesses translog.Witnesses
	Required  int
	Sources   []Source
	Issuers   []string
	Workflow  string
	Keyless   string
	Start     *Start
}

type Bundle struct {
	Trust Trust
	Stale bool
}

type Source struct{ Blob, Read, Write string }

type Fetcher interface {
	File(path string, limit int64) ([]byte, error)
}

var (
	ErrNotFound = errors.New("trust: not found")
	ErrTooLarge = errors.New("trust: too large")
)

func Adopt(_, _ []byte, _ int64) (State, error) {
	return State{}, fault.ErrNotImplemented
}

//nolint:gocritic // the contract passes the state by value
func Update(_ State, _ []Fetcher, _ int64) (State, bool, error) {
	return State{}, false, fault.ErrNotImplemented
}

func Load(_, _ []byte, _ int64) (Bundle, error) {
	return Bundle{}, fault.ErrNotImplemented
}

func (Bundle) Fresh() error {
	return fault.ErrNotImplemented
}

func (State) Encode() []byte {
	return nil
}

func ParseState(_ []byte) (State, error) {
	return State{}, fault.ErrNotImplemented
}

func ParseTrust(_ []byte, _ Root) (Trust, error) {
	return Trust{}, fault.ErrNotImplemented
}

func ParseRoot(_ []byte) (Root, error) {
	return Root{}, fault.ErrNotImplemented
}

func Sign(_ []byte, _ ...hybrid.Signer) ([]Signature, error) {
	return nil, fault.ErrNotImplemented
}
