package translog

import "iter"

func StatementRole(s *Statement) Role { return s.role }

func XEmptyRoot() [32]byte { return emptyRoot() }

func XLeafHash(entry []byte) [32]byte { return leafHash(entry) }

func XNodeHash(left, right [32]byte) [32]byte { return nodeHash(left, right) }

//nolint:nonamedreturns // the names say which result is which
func XHeadsFiles(heads iter.Seq2[string, Head]) (root string, files map[string][]byte) {
	return headsFiles(heads)
}

//nolint:gocritic // the shim mirrors the by-value methods
func (e Entry) XKind() string { return e.kind }

//nolint:gocritic // the shim mirrors the by-value methods
func (e Entry) XBy() string { return e.by }

//nolint:gocritic // the shim mirrors the by-value methods
func (e Entry) XTime() int64 { return e.time }

//nolint:gocritic // the shim mirrors the by-value methods
func (e Entry) XCarried() *int64 { return e.carried }

//nolint:gocritic // the shim mirrors the by-value methods
func (e Entry) XNumber(key string) (int64, bool) { return e.Number(key) }

//nolint:gocritic // the shim mirrors the by-value methods
func (e Entry) XWithBy(by string) Entry {
	e.by = by

	return e
}
