// Package fault holds the error codes of the trust contract.
//
//nolint:errname // the code is the error text of the contract
package fault

import "errors"

type Code string

func (c Code) Error() string { return string(c) }

const (
	BadRoot      Code = "bad_root"
	BadRole      Code = "bad_role"
	BadTrust     Code = "bad_trust"
	BadState     Code = "bad_state"
	RoleRollback Code = "role_rollback"
	TrustExpired Code = "trust_expired"
	ClockSkew    Code = "clock_skew"
	TimeAhead    Code = "time_ahead"
	Fork         Code = "fork"
	BadNote      Code = "bad_note"
	BadStatus    Code = "bad_status"
	NotFound     Code = "not_found"
	Unavailable  Code = "unavailable"
	RootStale    Code = "root_stale"
	BadProof     Code = "bad_proof"
)

var ErrNotImplemented = errors.New("trust: not implemented")

func Of(err error) Code {
	code, _ := errors.AsType[Code](err)

	return code
}

func First(codes []Code) Code {
	for _, code := range codes {
		if code != NotFound {
			return code
		}
	}

	return NotFound
}
