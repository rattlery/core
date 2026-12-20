// Package translog is the transparency log: entries, statements, notes, tiles, proofs and the witness step.
package translog

import (
	"github.com/rattlery/core/translog/clock"
)

//nolint:errname // the type name is the contract
type Code string

//nolint:errname // the codes are values of the contract type
const (
	CodeBadEntry      Code = "bad_entry"
	CodeBadStatement  Code = "bad_statement"
	CodeBadNote       Code = "bad_note"
	CodeBadProof      Code = "bad_proof"
	CodeFork          Code = "fork"
	CodeRollback      Code = "rollback"
	CodeTimeFell      Code = "time_fell"
	CodeTimeAhead     Code = "time_ahead"
	CodeBadSeal       Code = "bad_seal"
	CodeBadStart      Code = "bad_start"
	CodeSealFar       Code = "seal_far"
	CodeBadStatus     Code = "bad_status"
	CodeBadChain      Code = "bad_chain"
	CodeIndexStale    Code = "index_stale"
	CodeClockUnsynced Code = "clock_unsynced"
	CodeClockBehind   Code = "clock_behind"
)

func (c Code) Error() string {
	return string(c)
}

const (
	maxEntry      = 2048
	maxStatement  = 24576
	maxText       = 200
	maxListed     = 16
	maxBlocks     = 3
	WitnessSkew   = clock.WitnessSkew
	SealGap       = 600
	SealBound     = 2048
	maxScan       = 4096
	PageSize      = 256
	StatementLife = 3600
	PublishLife   = 86400
	maxNote       = 73728
	maxSigLines   = 16
	maxKeyName    = 64
	maxProof      = 63
	maxReceipt    = 77824
	maxBucket     = 16
	maxStatus     = 64
)

type Role string

const (
	RoleAccount  Role = "account"
	RoleOperator Role = "operator"
	RoleRelease  Role = "release"
	RoleJob      Role = "job"
)

type Class string

const (
	ClassStop  Class = "stop"
	ClassOther Class = "other"
)

type PathKind string

const (
	PathRoot       PathKind = "root"
	PathTargets    PathKind = "targets"
	PathSnapshot   PathKind = "snapshot"
	PathTimestamp  PathKind = "timestamp"
	PathStatus     PathKind = "status"
	PathTrust      PathKind = "trust"
	PathSigstore   PathKind = "sigstore"
	PathNotices    PathKind = "notices"
	PathCheckpoint PathKind = "checkpoint"
	PathSeal       PathKind = "seal"
	PathTile       PathKind = "tile"
	PathEntries    PathKind = "entries"
	PathHeads      PathKind = "heads"
	PathEvidence   PathKind = "evidence"
	PathReceipt    PathKind = "receipt"
	PathCache      PathKind = "cache"
	PathBlob       PathKind = "blob"
	PathKey        PathKind = "key"
	PathTombstone  PathKind = "tombstone"
	PathChain      PathKind = "chain"
	PathPackage    PathKind = "package"
	PathOwner      PathKind = "owner"
	PathSearch     PathKind = "search"
)
