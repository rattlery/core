// Package tier decides the tier of a published version.
package tier

import (
	"errors"
	"fmt"
	"slices"
)

type Name string

const (
	Imported  Name = "imported"
	Signed    Name = "signed"
	CIBuilt   Name = "ci-built"
	Rechecked Name = "re-checked"
	Pinned    Name = "pinned"
)

type Kind string

const (
	KindCI     Kind = "ci"
	KindLogin  Kind = "login"
	KindImport Kind = "import"
)

var ErrKind = errors.New("unknown publisher kind")

type Facts struct {
	Kind      Kind
	Rechecked bool
	Disputed  bool
}

// Of gives the tier of a version. A re-check counts only while no dispute stands.
// Pinned is never given here, since only the user's lock file can pin a version.
func Of(facts Facts) (Name, error) {
	var base Name

	switch facts.Kind {
	case KindCI:
		base = CIBuilt
	case KindLogin:
		base = Signed
	case KindImport:
		base = Imported
	default:
		return "", fmt.Errorf("%w: %q", ErrKind, facts.Kind)
	}

	if facts.Rechecked && !facts.Disputed {
		return Rechecked, nil
	}

	return base, nil
}

var order = []Name{ //nolint:gochecknoglobals // a fixed test value
	Imported,
	Signed,
	CIBuilt,
	Rechecked,
	Pinned,
}

// Rank orders the tiers from the lowest, starting at 1. An unknown name has rank 0.
func (n Name) Rank() int {
	return slices.Index(order, n) + 1
}

// Meets says whether the tier is at least the lowest one a user accepts.
func (n Name) Meets(lowest Name) bool {
	return n.Rank() > 0 && lowest.Rank() > 0 && n.Rank() >= lowest.Rank()
}

func Parse(text string) (Name, bool) {
	name := Name(text)

	return name, name.Rank() > 0
}
