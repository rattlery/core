package ledger

type PublisherView struct {
	Publisher string `json:"publisher"`
	Bound     int64  `json:"bound"`
	Since     int64  `json:"since"`
}

//nolint:govet // the field order is the contract
type VersionView struct {
	Version   string   `json:"version"`
	Manifest  string   `json:"manifest"`
	Publish   string   `json:"publish"`
	Index     int64    `json:"index"`
	By        string   `json:"by"`
	State     string   `json:"state"`
	Labels    []string `json:"labels"`
	Withdrawn bool     `json:"withdrawn"`
}
