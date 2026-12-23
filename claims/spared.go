package claims

import (
	"slices"
	"strconv"
	"strings"
)

// spared counts what a mark of the crate leaves out.
type spared struct {
	partial  int
	types    int
	running  int
	panicked int
	// specs are the functions whose spec replaces the mark, and partialSpecs those marked partial too.
	specs        int
	partialSpecs int
	// bound are the functions that both marks hold for only under their premises, and loose those
	// that only never_panics holds for.
	bound int
	loose int

	macros bool
	panics bool
	unread bool
	// written says that a macro may write functions with premises.
	written bool
	// bounds says that both marks take the methods of type bounds as given, and looseBounds that
	// only never_panics does.
	bounds      bool
	looseBounds bool
	async       bool
}

func (s *spared) count(one *function) {
	switch {
	case one.test:
	case one.spec:
		s.specs++

		if one.partial {
			s.partial++
			s.partialSpecs++
		}
	default:
		s.words(one)
		s.rests(one)
	}
}

func (s *spared) words(one *function) {
	if !one.mayPanic && slices.ContainsFunc(one.clauses, premise) {
		if one.partial || one.mayRun {
			s.loose++
		} else {
			s.bound++
		}
	}

	if one.mayPanic {
		s.panicked++
	}

	if one.partial {
		s.partial++
	} else if one.mayRun || one.mayPanic {
		s.running++
	}
}

func (s *spared) rests(one *function) {
	plain := !one.partial && !one.mayRun

	if !one.mayPanic && (one.bounded || one.within == wordTrait && one.body) {
		s.looseBounds = true
		s.bounds = s.bounds || plain
	}

	s.async = s.async || one.async && plain && !one.mayPanic
}

func (r *reader) spared(kept func(at int) bool) spared {
	var out spared

	for _, one := range r.functions {
		if kept(one.at) {
			out.count(one)
		}
	}

	for _, at := range r.types {
		if kept(at) {
			out.types++
		}
	}

	for _, one := range r.macros {
		if kept(one.at) {
			out.macro(one)
		}
	}

	return out
}

func (s *spared) macro(one macro) {
	s.macros = s.macros || one.spares
	s.panics = s.panics || one.panics
	s.unread = s.unread || one.unread
	s.written = s.written || one.bound
	s.bounds = s.bounds || one.generic
	s.async = s.async || one.async
}

func (s *spared) add(more *spared) {
	s.partial += more.partial
	s.types += more.types
	s.running += more.running
	s.panicked += more.panicked
	s.specs += more.specs
	s.partialSpecs += more.partialSpecs
	s.macros = s.macros || more.macros
	s.panics = s.panics || more.panics
	s.unread = s.unread || more.unread
	s.bound += more.bound
	s.loose += more.loose
	s.written = s.written || more.written
	s.bounds = s.bounds || more.bounds
	s.looseBounds = s.looseBounds || more.looseBounds
	s.async = s.async || more.async
}

// except says what the crate's mark does not hold for, or nothing.
func (s *spared) except(mark string) string {
	var parts []string

	last := ""
	count := func(number int, one, with string) {
		if number == 0 {
			return
		}

		part := strconv.Itoa(number) + " "
		if one != last {
			part += one
			if number > 1 {
				part += "s"
			}

			part += " "
		}

		last = one

		parts = append(parts, part+with)
	}

	macros, specs := s.panics, s.specs

	if mark == markTotal {
		macros, specs = s.macros, s.specs-s.partialSpecs

		count(s.partial, "function", "marked partial")
		count(s.types, "type", "marked partial")
		count(s.running, "function", "with total_if or panics_only_if")
	} else {
		count(s.panicked, "function", "with panics_only_if")
	}

	count(specs, "function", "with a separate spec")

	if macros {
		parts = append(parts, "functions that macros write")
	}

	if s.unread {
		parts = append(parts, "code that is not read")
	}

	if len(parts) == 0 {
		return ""
	}

	return "except " + strings.Join(parts, ", ")
}

// under says for what the crate's mark holds only where a function is called as it requires.
func (s *spared) under(mark string) string {
	number, macros := s.bound, s.macros
	if mark != markTotal {
		number, macros = number+s.loose, s.panics
	}

	var parts []string

	switch number {
	case 0:
	case 1:
		parts = append(parts, "1 function")
	default:
		parts = append(parts, strconv.Itoa(number)+" functions")
	}

	if s.written && !macros {
		parts = append(parts, "functions that macros write")
	}

	if len(parts) == 0 {
		return ""
	}

	return "only under what they require for " + strings.Join(parts, " and ")
}

// given says what the crate's mark takes as given of the types that a caller picks, and what it
// leaves open of a future.
func (s *spared) given(mark string) string {
	bounds, polls := "", ""

	if s.bounds || s.looseBounds && mark != markTotal {
		bounds = givenBounds
	}

	if s.async && mark == markTotal {
		polls = onlyPolls
	}

	return also(bounds, polls)
}

// noted gives a short scope with more said after it, and copies no more of a long one than it keeps.
func noted(scope, more string) string {
	if len(scope) > maxName {
		return clip(scope, maxName)
	}

	return clip(also(scope, more), maxName)
}

// also joins the scopes that are not empty.
func also(scopes ...string) string {
	return strings.Join(slices.DeleteFunc(scopes, func(one string) bool { return one == "" }), "; ")
}
