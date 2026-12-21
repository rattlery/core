package recheck

import (
	"fmt"
	"slices"

	"github.com/rattlery/core/claims"
)

type Outcome string

const (
	Match  Outcome = "match"
	Differ Outcome = "differs"
)

const (
	statusAdmitted = "admitted"
	statusAccepted = "accepted"
	statusProved   = "proved"
)

// Judge gives one property per claimed one, proved when the compiler admitted or accepted it.
func Judge(claimed []claims.Property, statuses []Status) []Property {
	proved := map[string]bool{}

	for _, st := range statuses {
		if st.Status == statusAdmitted || st.Status == statusAccepted {
			proved[st.Name] = true
		}
	}

	props := make([]Property, 0, len(claimed))
	for _, prop := range claimed {
		props = append(props, Property{Name: prop.Name, Proved: proved[prop.Name]})
	}

	return props
}

func AllProved(props []Property) bool {
	return len(props) > 0 && !slices.ContainsFunc(props, func(prop Property) bool {
		return !prop.Proved
	})
}

// Compare is an error when the checked names are not the claimed names, Differ when a claimed
// proved property was not proved, and Match otherwise.
func Compare(claimed []claims.Property, checked []Property) (Outcome, error) {
	want := make([]string, 0, len(claimed))
	for _, prop := range claimed {
		want = append(want, prop.Name)
	}

	got := make([]string, 0, len(checked))
	proved := map[string]bool{}

	for _, prop := range checked {
		got = append(got, prop.Name)
		proved[prop.Name] = prop.Proved
	}

	slices.Sort(want)
	slices.Sort(got)

	if !slices.Equal(want, got) {
		return "", fmt.Errorf("%w: properties differ from the claim", ErrVerdict)
	}

	for _, prop := range claimed {
		if prop.Status == statusProved && !proved[prop.Name] {
			return Differ, nil
		}
	}

	return Match, nil
}

// Check judges the compiler's statuses against the claims and compares the result.
func Check(claimed []claims.Property, statuses []Status) (Outcome, []Property, error) {
	props := Judge(claimed, statuses)

	out, err := Compare(claimed, props)

	return out, props, err
}
