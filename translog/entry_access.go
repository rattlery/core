package translog

//nolint:gocritic // the contract passes it by value
func (e Entry) Kind() string { return e.kind }

//nolint:gocritic // the contract passes it by value
func (e Entry) By() string { return e.by }

//nolint:gocritic // the contract passes it by value
func (e Entry) Evidence() string { return e.evidence }

//nolint:gocritic // the contract passes it by value
func (e Entry) Prev() string { return e.prev }

//nolint:gocritic // the contract passes it by value
func (e Entry) Time() int64 { return e.time }

//nolint:gocritic // the contract passes it by value
func (e Entry) Carried() *int64 { return e.carried }
