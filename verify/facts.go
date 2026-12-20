package verify

import (
	"strings"

	"github.com/rattlery/core/accept"
	"github.com/rattlery/core/ledger"
)

func known(label string) bool {
	switch label {
	case accept.LabelAdvisory, accept.LabelPending, accept.LabelQuarantined,
		accept.LabelRevoked, accept.LabelYanked:
		return true
	}

	return false
}

//nolint:gocritic,revive // the signature is the contract
func Facts(version ledger.VersionView, _ ledger.OwnerView, stale bool) accept.Facts {
	evidence := accept.EvidenceNone

	switch {
	case strings.HasPrefix(version.By, "key:"):
		evidence = accept.EvidenceKey
	case strings.HasPrefix(version.By, "ci:"):
		evidence = accept.EvidenceCI
	default:
	}

	labels := make([]string, 0, len(version.Labels)+1)

	for _, label := range version.Labels {
		if known(label) {
			labels = append(labels, label)
		}
	}

	if stale {
		labels = append(labels, accept.LabelStale)
	}

	return accept.Facts{Evidence: evidence, Rechecked: false, Labels: labels}
}
