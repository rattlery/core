//go:build race

package defs_test

// Under -race sync.Pool drops items at random, so regexp allocates its state again: about 1.4 GiB.
const allocLimit = 1800 << 20
