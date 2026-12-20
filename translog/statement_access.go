package translog

import "github.com/rattlery/core/canon"

const MaxBucket = maxBucket

//nolint:gocritic // the contract passes it by value
func (s Statement) Value() canon.Value { return s.value }

//nolint:gocritic // the contract passes it by value
func (s Statement) Key() string { return s.key }

//nolint:gocritic // the contract passes it by value
func (s Statement) Bundle() string { return s.bundle }
