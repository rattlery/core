package recheck

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/rattlery/core/claims"
)

const (
	MaxClaims = claims.MaxProperties
	MaxName   = 200
	MaxDepth  = 64
)

var (
	ErrNoClaims  = errors.New("recheck: no claimed properties")
	ErrClaim     = errors.New("recheck: bad claim")
	ErrDuplicate = errors.New("recheck: duplicate name")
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
	statusAssumed  = "assumed"
	statusFailed   = "failed"
)

func nameOK(name string) bool {
	if name == "" || len(name) > MaxName || !utf8.ValidString(name) {
		return false
	}

	return !strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r == 0x7f })
}

func validateClaims(claimed []claims.Property) error {
	if len(claimed) == 0 {
		return ErrNoClaims
	}

	if len(claimed) > MaxClaims {
		return fmt.Errorf("%w: more than %d properties", ErrClaim, MaxClaims)
	}

	for _, prop := range claimed {
		switch prop.Status {
		case statusProved, statusAssumed, statusFailed:
		default:
			return fmt.Errorf("%w: status %q of %q", ErrClaim, prop.Status, prop.Name)
		}

		if !nameOK(prop.Name) {
			return fmt.Errorf("%w: name %q", ErrClaim, prop.Name)
		}
	}

	return nil
}

// CheckUnique is ErrDuplicate when two claims share a name, which a new publish may not.
func CheckUnique(claimed []claims.Property) error {
	seen := make(map[string]bool, len(claimed))

	for _, prop := range claimed {
		if seen[prop.Name] {
			return fmt.Errorf("%w: claim %q", ErrDuplicate, prop.Name)
		}

		seen[prop.Name] = true
	}

	return nil
}

// Judge gives one property per distinct name, in claim order, proved when every claim of that name
// is met by a declaration that the compiler admitted or accepted and that has every text the claim
// shows. A claim that no declaration of its name meets is matched by what it covers to a name that
// gained a module.
func Judge(claimed []claims.Property, statuses []Status) ([]Property, error) {
	err := validateClaims(claimed)
	if err != nil {
		return nil, err
	}

	declared := make(map[string]Status, len(statuses))
	covering := make(map[string][]Status, len(statuses))

	for _, stat := range statuses {
		_, dup := declared[stat.Name]
		if dup {
			return nil, fmt.Errorf("%w: declaration %q", ErrDuplicate, stat.Name)
		}

		declared[stat.Name] = stat
		covering[stat.Covers] = append(covering[stat.Covers], stat)
	}

	props := make([]Property, 0, len(claimed))
	listed := make(map[string]int, len(claimed))

	for _, prop := range claimed {
		stat := declared[prop.Name]
		proved := proves(&stat, &prop) || renamed(covering[prop.Covers], &prop)

		at, twice := listed[prop.Name]
		if twice {
			props[at].Proved = props[at].Proved && proved

			continue
		}

		listed[prop.Name] = len(props)
		props = append(props, Property{Name: prop.Name, Proved: proved})
	}

	return props, nil
}

func proves(stat *Status, prop *claims.Property) bool {
	return (stat.Status == statusAdmitted || stat.Status == statusAccepted) &&
		same(prop.Says, stat.Says) && same(prop.Scope, stat.Scope) &&
		same(prop.Covers, stat.Covers) && same(prop.Statement, stat.Statement)
}

// renamed holds when exactly one declaration is the claim under a longer name, and it is proved.
// Its scope has to be the claim's own, so that no new assumption passes unsaid.
func renamed(covered []Status, prop *claims.Property) bool {
	if prop.Covers == "" {
		return false
	}

	found, proved := 0, false

	for idx := range covered {
		stat := &covered[idx]
		if strings.HasSuffix(stat.Name, "::"+prop.Name) && stat.Scope == prop.Scope &&
			same(prop.Says, stat.Says) && same(prop.Statement, stat.Statement) {
			found, proved = found+1, proves(stat, prop)
		}
	}

	return found == 1 && proved
}

// same holds when a claim gives no text to show, or the source's own.
func same(claimed, declared string) bool { return claimed == "" || claimed == declared }

func AllProved(props []Property) bool {
	return len(props) > 0 && !slices.ContainsFunc(props, func(prop Property) bool {
		return !prop.Proved
	})
}

// Differing gives the names of the properties that the check did not prove and that are claimed as
// proved, or all it did not prove when none is claimed as proved, each once and in claim order. It is
// an error when the claims or the checked names are malformed or the names differ.
func Differing(claimed []claims.Property, checked []Property) ([]string, error) {
	err := validateClaims(claimed)
	if err != nil {
		return nil, err
	}

	proved, err := byName(checked)
	if err != nil {
		return nil, err
	}

	if len(proved) != distinct(claimed) {
		return nil, fmt.Errorf("%w: properties differ from the claim", ErrVerdict)
	}

	var names []string

	listed := make(map[string]bool, len(proved))

	unbuilt := !slices.ContainsFunc(claimed, func(prop claims.Property) bool {
		return prop.Status == statusProved
	})

	for _, prop := range claimed {
		held, ok := proved[prop.Name]
		if !ok {
			return nil, fmt.Errorf("%w: properties differ from the claim", ErrVerdict)
		}

		differs := !held && (unbuilt || prop.Status == statusProved)
		if differs && !listed[prop.Name] {
			names = append(names, prop.Name)
			listed[prop.Name] = true
		}
	}

	return names, nil
}

func byName(checked []Property) (map[string]bool, error) {
	proved := make(map[string]bool, len(checked))

	for _, prop := range checked {
		_, dup := proved[prop.Name]
		if dup {
			return nil, fmt.Errorf("%w: checked %q", ErrDuplicate, prop.Name)
		}

		proved[prop.Name] = prop.Proved
	}

	return proved, nil
}

func distinct(claimed []claims.Property) int {
	names := make(map[string]bool, len(claimed))
	for _, prop := range claimed {
		names[prop.Name] = true
	}

	return len(names)
}

// Compare is Differ when Differing names a property, Match when it names none, and an error when
// Differing is one.
func Compare(claimed []claims.Property, checked []Property) (Outcome, error) {
	names, err := Differing(claimed, checked)
	if err != nil {
		return "", err
	}

	if len(names) > 0 {
		return Differ, nil
	}

	return Match, nil
}

// Check judges the compiler's statuses against the claims and compares the result.
func Check(claimed []claims.Property, statuses []Status) (Outcome, []Property, error) {
	props, err := Judge(claimed, statuses)
	if err != nil {
		return "", nil, err
	}

	out, err := Compare(claimed, props)

	return out, props, err
}
