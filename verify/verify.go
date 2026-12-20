// Package verify is what a client reads and verifies offline: the read tree, dependency
// trees, releases and toolchain install evidence.
package verify

import (
	"errors"

	"github.com/rattlery/core/accept"
	"github.com/rattlery/core/ledger"
	"github.com/rattlery/core/translog"
)

const (
	ReleaseDelay    = 86400
	MaxTreePackages = 2048
	MaxTreeDepth    = 64
	MaxTreeBytes    = 8589934592
	MaxTreeEntries  = 1000000
	CacheChanging   = 60
	CacheMiss       = 10
	CacheBlob       = 86400
	MaxCacheLines   = 32
	MaxSearchShard  = 262144
	MaxChecksums    = 65536
	MaxReleaseWalk  = 64
)

const (
	CodeBadEvidence    = "bad_evidence"
	CodeLockMismatch   = "lock_mismatch"
	CodeDepMismatch    = "dep_mismatch"
	CodeTreeLimit      = "tree_limit"
	CodeBadFile        = "bad_file"
	CodeGone           = "gone"
	CodeBadTombstone   = "bad_tombstone"
	CodeUnseenStop     = "unseen_stop"
	CodeBadChecksums   = "bad_checksums"
	CodeBadFormat      = "bad_format"
	CodeReleaseRefused = "release_refused"
	CodeReleaseWait    = "release_wait"
	CodeTrustExpired   = "trust_expired"
)

var (
	ErrNotFound       = errors.New("verify: not found")
	ErrUnavailable    = errors.New("verify: unavailable")
	ErrNotImplemented = errors.New("verify: not implemented")
)

type Error struct{ Code, Detail string }

func through(err error) error { return err }

func fail(code, detail string) error { return &Error{Code: code, Detail: detail} }

func (e *Error) Error() string {
	if e.Detail == "" {
		return "verify: " + e.Code
	}

	return "verify: " + e.Code + ": " + e.Detail
}

type Keyless interface {
	Verify(bundle []byte, digest [32]byte, trustedRoot []byte) (translog.Parts, error)
}

type Input struct {
	Name, Version string
	Manifest      string
}

type Limits struct {
	Packages, Depth int
	Bytes, Entries  int64
}

type Source interface {
	Chain(chain string) (*ledger.Chain, error)
	File(path string) ([]byte, error)
}

type Resolved struct {
	Name, Version, Manifest string
	Files                   map[string]string
	Result                  accept.Result
}

type Mode uint8

const (
	Install Mode = iota + 1
	Upgrade
	Urgent
)

//nolint:govet // the field order is the contract
type Sums struct {
	Source string
	Files  map[string]string
}
