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

const twice = 2

// Duplicates gives the names that more than one claim has, each once and in claim order.
func Duplicates(claimed []claims.Property) []string {
	seen := make(map[string]int, len(claimed))

	var names []string

	for _, prop := range claimed {
		seen[prop.Name]++
		if seen[prop.Name] == twice {
			names = append(names, prop.Name)
		}
	}

	return names
}

// Judge gives one property per claim, in claim order, and the names that several claims share. A
// claim is proved when a declaration that the compiler admitted or accepted has its name and every
// text the claim shows, or covers it under a name that gained a module.
func Judge(claimed []claims.Property, statuses []Status) ([]Property, []string, error) {
	met, err := meet(claimed, statuses)
	if err != nil {
		return nil, nil, err
	}

	props := make([]Property, 0, len(claimed))
	for idx := range claimed {
		props = append(props, Property{Name: claimed[idx].Name, Proved: met[idx] != nil})
	}

	return props, Duplicates(claimed), nil
}

// meet gives the proved declaration that each claim is, or nil.
func meet(claimed []claims.Property, statuses []Status) ([]*Status, error) {
	err := validateClaims(claimed)
	if err != nil {
		return nil, err
	}

	declared := make(map[string]*Status, len(statuses))
	covering := make(map[string][]*Status, len(statuses))

	for idx := range statuses {
		stat := &statuses[idx]
		name := claims.Name(stat.Name)

		_, dup := declared[name]
		if dup {
			return nil, fmt.Errorf("%w: declaration %q", ErrDuplicate, stat.Name)
		}

		declared[name] = stat
		covering[stat.Covers] = append(covering[stat.Covers], stat)
	}

	met := make([]*Status, len(claimed))

	for idx := range claimed {
		prop := &claimed[idx]

		met[idx] = declared[prop.Name]
		if met[idx] == nil || !proves(met[idx], prop) {
			met[idx] = renamed(covering[prop.Covers], prop)
		}
	}

	return met, nil
}

func proves(stat *Status, prop *claims.Property) bool {
	return (stat.Status == statusAdmitted || stat.Status == statusAccepted) &&
		same(prop.Says, stat.Says) && same(prop.Scope, stat.Scope) &&
		same(prop.Covers, stat.Covers) && same(prop.Statement, stat.Statement)
}

// renamed gives the one declaration that is the claim under a longer name, if it is proved. A name
// that was cut no longer ends in the claim's, so its own name stands in where no other fits.
func renamed(covered []*Status, prop *claims.Property) *Status {
	if prop.Covers == "" {
		return nil
	}

	fit := fitting(covered, prop, func(stat *Status) bool {
		return strings.HasSuffix(stat.Name, "::"+prop.Name)
	})
	if len(fit) == 0 {
		fit = fitting(covered, prop, func(stat *Status) bool { return stat.ownName == prop.Name })
	}

	if len(fit) != 1 || !proves(fit[0], prop) {
		return nil
	}

	return fit[0]
}

// fitting wants the claim's own scope, so that no new assumption passes unsaid.
func fitting(covered []*Status, prop *claims.Property, named func(*Status) bool) []*Status {
	var fit []*Status

	for _, stat := range covered {
		if named(stat) && stat.Scope == prop.Scope &&
			same(prop.Says, stat.Says) && same(prop.Statement, stat.Statement) {
			fit = append(fit, stat)
		}
	}

	return fit
}

// same holds when a claim gives no text to show, or the source's own.
func same(claimed, declared string) bool { return claimed == "" || claimed == declared }

func AllProved(props []Property) bool {
	return len(props) > 0 && !slices.ContainsFunc(props, func(prop Property) bool {
		return !prop.Proved
	})
}

// Differing gives the names of the properties that the check did not prove and that are claimed as
// proved, or, when none is claimed as proved, all it did not prove but those left open by the
// source, each once and in claim order.
// Claims that share a name pair with its checked properties in order. It is an error when the
// claims or the checked names are malformed or the names differ.
func Differing(claimed []claims.Property, checked []Property) ([]string, error) {
	err := validateClaims(claimed)
	if err != nil {
		return nil, err
	}

	if len(checked) != len(claimed) {
		return nil, fmt.Errorf("%w: properties differ from the claim", ErrVerdict)
	}

	held := make(map[string][]bool, len(checked))
	for _, prop := range checked {
		held[prop.Name] = append(held[prop.Name], prop.Proved)
	}

	var names []string

	listed := make(map[string]bool, len(held))

	unbuilt := !slices.ContainsFunc(claimed, func(prop claims.Property) bool {
		return prop.Status == statusProved
	})

	for _, prop := range claimed {
		left := held[prop.Name]
		if len(left) == 0 {
			return nil, fmt.Errorf("%w: properties differ from the claim", ErrVerdict)
		}

		held[prop.Name] = left[1:]

		if !left[0] && counts(prop.Status, prop.Scope, unbuilt) && !listed[prop.Name] {
			names = append(names, prop.Name)
			listed[prop.Name] = true
		}
	}

	return names, nil
}

func counts(status, scope string, unbuilt bool) bool {
	return status == statusProved || unbuilt && !strings.HasPrefix(scope, claims.LeftOpen)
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
	props, _, err := Judge(claimed, statuses)
	if err != nil {
		return "", nil, err
	}

	out, err := Compare(claimed, props)

	return out, props, err
}
