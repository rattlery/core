package ledger

func ReduceRebuilding(name string, facts []Fact, roles Roles, blocks Blocks) *Chain {
	chain := newChain(name, roles, blocks)
	chain.rebuildAll = true

	for idx := range facts {
		chain.Apply(facts[idx])
	}

	return chain
}
