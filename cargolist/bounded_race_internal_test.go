//go:build race

package cargolist

// Under -race sync.Pool drops items at random, so what is allocated says nothing about the code.
const memoryBounded = false
