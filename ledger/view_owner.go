package ledger

//nolint:govet // the field order is the contract
type OwnerView struct {
	Chain    string        `json:"chain"`
	Reserved bool          `json:"reserved"`
	Released bool          `json:"released"`
	Tag      string        `json:"tag"`
	Keys     []KeyView     `json:"keys"`
	Waiting  []WaitView    `json:"waiting"`
	Lapses   []Lapse       `json:"lapses"`
	Packages []PackageView `json:"packages"`
}

//nolint:govet // the field order is the contract
type KeyView struct {
	ID     string `json:"id"`
	Origin string `json:"origin"`
	State  string `json:"state"`
	Added  int64  `json:"added"`
	Since  int64  `json:"since"`
	Ends   int64  `json:"ends"`
	Via    string `json:"via"`
}

//nolint:govet // the field order is the contract
type WaitView struct {
	Entry   string `json:"entry"`
	Index   int64  `json:"index"`
	Of      string `json:"of"`
	Subject string `json:"subject"`
	Counts  int64  `json:"counts"`
}

type PackageView struct {
	Name       string          `json:"name"`
	Rule       string          `json:"rule"`
	Publishers []PublisherView `json:"publishers"`
	Versions   []VersionView   `json:"versions"`
}
