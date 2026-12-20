// Package clock is the one reader of time for the log.
package clock

import (
	"errors"
	"time"
)

const (
	MaxBound    = 5 * time.Second
	WitnessSkew = 600
)

var (
	ErrUnsynced = errors.New("clock_unsynced")
	ErrBehind   = errors.New("clock_behind")
)

type Reading struct {
	Seconds int64
	Bound   time.Duration
	Synced  bool
	Newest  int64
}

func Host(seconds, newest int64) Reading {
	return Reading{Seconds: seconds, Bound: 0, Synced: true, Newest: newest}
}

//nolint:varnamelen // short name in a short scope
func Now(r Reading, floor int64) (int64, error) {
	if !r.Synced || r.Bound > MaxBound {
		return 0, ErrUnsynced
	}

	if r.Seconds < floor || r.Seconds < r.Newest-WitnessSkew {
		return 0, ErrBehind
	}

	return r.Seconds, nil
}
