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
	err := validateClaims(claimed)
	if err != nil {
		return nil, nil, err
	}

	declared := make(map[string]Status, len(statuses))
	covering := make(map[string][]Status, len(statuses))

	for _, stat := range statuses {
		_, dup := declared[stat.Name]
		if dup {
			return nil, nil, fmt.Errorf("%w: declaration %q", ErrDuplicate, stat.Name)
		}

		declared[stat.Name] = stat
		covering[stat.Covers] = append(covering[stat.Covers], stat)
	}

	shared := Duplicates(claimed)
	among := newRepeats(claimed, shared, statuses)
	props := make([]Property, 0, len(claimed))

	for _, prop := range claimed {
		var proved bool

		if among.holds(prop.Name) {
			proved = among.proved(&prop)
		} else {
			stat := declared[prop.Name]
			proved = proves(&stat, &prop) || renamed(covering[prop.Covers], &prop)
		}

		props = append(props, Property{Name: prop.Name, Proved: proved})
	}

	return props, shared, nil
}

// repeats judges the claims that share a name, so that none of them hides behind another: there
// must be a declaration for each, and every declaration that could be a claim must be proved.
type repeats struct {
	claims   map[string]int
	alike    map[claims.Property]int
	declared map[string][]Status
}

func newRepeats(claimed []claims.Property, shared []string, statuses []Status) repeats {
	out := repeats{
		claims:   make(map[string]int, len(shared)),
		alike:    map[claims.Property]int{},
		declared: make(map[string][]Status, len(shared)),
	}

	for _, name := range shared {
		out.claims[name] = 0
	}

	for _, prop := range claimed {
		if out.holds(prop.Name) {
			out.claims[prop.Name]++
			out.alike[identity(&prop)]++
		}
	}

	for _, stat := range statuses {
		for _, name := range shortNames(stat.Name) {
			if out.holds(name) {
				out.declared[name] = append(out.declared[name], stat)
			}
		}
	}

	return out
}

func (r *repeats) holds(name string) bool {
	_, ok := r.claims[name]

	return ok
}

func (r *repeats) proved(prop *claims.Property) bool {
	all := r.declared[prop.Name]
	if len(all) < r.claims[prop.Name] {
		return false
	}

	found := 0

	for idx := range all {
		stat := &all[idx]
		if stat.Scope != prop.Scope || !same(prop.Says, stat.Says) ||
			!same(prop.Covers, stat.Covers) || !same(prop.Statement, stat.Statement) {
			continue
		}

		if !proves(stat, prop) {
			return false
		}

		found++
	}

	return found >= r.alike[identity(prop)]
}

// identity is what tells two claims apart. Their status does not.
func identity(prop *claims.Property) claims.Property {
	out := *prop
	out.Status = ""

	return out
}

// shortNames gives the claim names a declaration can stand for: its own, without the modules in
// front, and without the number that told it from a twin.
func shortNames(name string) []string {
	names := []string{name}

	stem := strings.TrimRight(name, "0123456789")
	if len(stem) < len(name) && strings.HasSuffix(stem, ".") {
		names = append(names, strings.TrimSuffix(stem, "."))
	}

	for _, full := range names {
		for {
			_, rest, ok := strings.Cut(full, "::")
			if !ok {
				break
			}

			names, full = append(names, rest), rest
		}
	}

	return names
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
// proved, or all it did not prove when none is claimed as proved, each once and in claim order.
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

		differs := !left[0] && (unbuilt || prop.Status == statusProved)
		if differs && !listed[prop.Name] {
			names = append(names, prop.Name)
			listed[prop.Name] = true
		}
	}

	return names, nil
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
