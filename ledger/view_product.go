package ledger

type ProductView struct {
	Chain      string         `json:"chain"`
	Releases   []ReleaseView  `json:"releases"`
	Advisories []AdvisoryView `json:"advisories"`
}

//nolint:govet // the field order is the contract
type ReleaseView struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	Checksums string `json:"checksums"`
	Index     int64  `json:"index"`
	Hash      string `json:"hash"`
}

//nolint:govet // the field order is the contract
type AdvisoryView struct {
	Versions []string `json:"versions"`
	Hashes   []string `json:"hashes"`
	Entry    string   `json:"entry"`
}
