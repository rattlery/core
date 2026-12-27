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
// text the claim shows, or covers it under a name that gained a module. One that InDoubt gives a
// reason for is not proved.
func Judge(claimed []claims.Property, statuses []Status) ([]Property, []string, error) {
	met, _, err := meet(claimed, statuses)
	if err != nil {
		return nil, nil, err
	}

	props := make([]Property, 0, len(claimed))
	for idx := range claimed {
		props = append(props, Property{Name: claimed[idx].Name, Proved: met[idx] != nil})
	}

	return props, Duplicates(claimed), nil
}

// InDoubt gives for each claim, in claim order, why Judge cannot tell what it means, or nothing.
// That is so when it has no statement and fits a proved property and one that is not.
func InDoubt(claimed []claims.Property, statuses []Status) ([]string, error) {
	_, doubts, err := meet(claimed, statuses)

	return doubts, err
}

// meet gives the proved declaration that each claim is, or nil, and the doubt about each.
func meet(claimed []claims.Property, statuses []Status) ([]*Status, []string, error) {
	err := validateClaims(claimed)
	if err != nil {
		return nil, nil, err
	}

	from, err := read(statuses)
	if err != nil {
		return nil, nil, err
	}

	met, doubts := make([]*Status, len(claimed)), make([]string, len(claimed))

	for idx := range claimed {
		prop := &claimed[idx]

		found := from.declared[prop.Name]
		if found == nil || !proves(found, prop) {
			found = renamed(from.covering[prop.Covers], prop)
		}

		if found != nil {
			doubts[idx] = from.unproved.doubt(found, prop)
		}

		if doubts[idx] == "" {
			met[idx] = found
		}
	}

	return met, doubts, nil
}

type declarations struct {
	declared map[string]*Status
	covering map[string][]*Status
	unproved rivals
}

func read(statuses []Status) (*declarations, error) {
	into := &declarations{
		declared: make(map[string]*Status, len(statuses)),
		covering: make(map[string][]*Status, len(statuses)),
		unproved: rivals{},
	}

	for idx := range statuses {
		stat := &statuses[idx]
		if !stat.proved() && stat.Covers != "" {
			into.unproved.add(stat)

			continue
		}

		name := claims.Name(stat.Name)

		_, dup := into.declared[name]
		if dup {
			return nil, fmt.Errorf("%w: declaration %q", ErrDuplicate, stat.Name)
		}

		into.declared[name] = stat
		into.covering[stat.Covers] = append(into.covering[stat.Covers], stat)
	}

	return into, nil
}

func (s *Status) proved() bool { return s.Status == statusAdmitted || s.Status == statusAccepted }

func proves(stat *Status, prop *claims.Property) bool { return stat.proved() && shows(stat, prop) }

// shows holds when every text that the claim gives is the declaration's.
func shows(stat *Status, prop *claims.Property) bool {
	return same(prop.Says, stat.Says) && (prop.Scope == "" || scoped(prop.Scope, stat.Scope)) &&
		same(prop.Covers, stat.Covers) && same(prop.Statement, stat.Statement)
}

// rivals holds the properties that are not proved by the last part of each of their names.
type rivals map[string][]*Status

func lastPart(name string) string { return name[strings.LastIndex(name, ":")+1:] }

func (r rivals) add(stat *Status) {
	part, own := lastPart(stat.Name), lastPart(stat.ownName)
	r[part] = append(r[part], stat)

	if own != part && own != "" {
		r[own] = append(r[own], stat)
	}
}

func (r rivals) doubt(found *Status, prop *claims.Property) string {
	if prop.Statement != "" {
		return ""
	}

	for _, stat := range r[lastPart(prop.Name)] {
		named := stat.Name == prop.Name || stat.ownName == prop.Name || adds(stat, prop)
		if named && shows(stat, prop) {
			return fmt.Sprintf(
				"it fits %q, which is proved, and %q, which is not: give the statement it means",
				found.Name, stat.Name,
			)
		}
	}

	return ""
}

// adds holds when the declaration's name is the claim's with a module in front.
func adds(stat *Status, prop *claims.Property) bool {
	return strings.HasSuffix(stat.Name, "::"+prop.Name)
}

// renamed gives the one declaration that is the claim under a longer name, if it is proved. A name
// that was cut no longer ends in the claim's, so its own name stands in where no other fits.
func renamed(covered []*Status, prop *claims.Property) *Status {
	if prop.Covers == "" {
		return nil
	}

	fit := fitting(covered, prop, func(stat *Status) bool { return adds(stat, prop) })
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
		if named(stat) && scoped(prop.Scope, stat.Scope) &&
			same(prop.Says, stat.Says) && same(prop.Statement, stat.Statement) {
			fit = append(fit, stat)
		}
	}

	return fit
}

// scoped holds for the declaration's scope, or for the one it had before claims.ForeignScope.
func scoped(claimed, declared string) bool {
	return claimed == declared || claimed == claims.WithoutForeign(declared)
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
