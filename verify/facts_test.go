package verify_test

import (
	"slices"
	"testing"

	"github.com/rattlery/core/accept"
	"github.com/rattlery/core/ledger"
	"github.com/rattlery/core/verify"
)

const keyBy = "key:abc"

func factsOf(by string, labels []string, stale bool) accept.Facts {
	var version ledger.VersionView

	var owner ledger.OwnerView

	version.By, version.Labels = by, labels

	return verify.Facts(version, owner, stale)
}

func TestFactsEvidence(t *testing.T) {
	t.Parallel()

	for giver, want := range map[string]string{
		keyBy:                          accept.EvidenceKey,
		"ci:github:1/2:w@refs/tags/v*": accept.EvidenceCI,
		"login:abc":                    accept.EvidenceNone,
	} {
		facts := factsOf(giver, nil, false)

		if facts.Evidence != want || facts.Rechecked {
			t.Errorf("%s: evidence %s rechecked %v", giver, facts.Evidence, facts.Rechecked)
		}
	}
}

func TestFactsLabels(t *testing.T) {
	t.Parallel()

	dropped := factsOf(keyBy, []string{accept.LabelYanked, "invented"}, false)
	if !slices.Equal(dropped.Labels, []string{accept.LabelYanked}) {
		t.Errorf("labels %v", dropped.Labels)
	}

	stale := factsOf(keyBy, []string{accept.LabelRevoked}, true)
	if !slices.Equal(stale.Labels, []string{accept.LabelRevoked, accept.LabelStale}) {
		t.Errorf("labels %v", stale.Labels)
	}
}
