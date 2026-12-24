package recheck

import (
	"slices"

	"github.com/rattlery/core/claims"
)

// Stated gives each claim that Judge finds proved the words of its declaration, with the libraries
// it does not cover at the end of its scope. Every other claim comes back as it was made.
func Stated(claimed []claims.Property, statuses []Status) ([]claims.Property, error) {
	met, _, err := meet(claimed, statuses)
	if err != nil {
		return nil, err
	}

	out := slices.Clone(claimed)

	for idx, stat := range met {
		if stat == nil {
			continue
		}

		prop := &out[idx]
		prop.Says, prop.Covers, prop.Statement = stat.Says, stat.Covers, stat.Statement
		prop.Scope = stat.Scope

		if prop.Scope != "" && stat.uncovered != "" {
			prop.Scope += "; "
		}

		prop.Scope += stat.uncovered
	}

	return out, nil
}
