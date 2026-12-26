package defs

import (
	"maps"
	"slices"
	"strings"

	"github.com/rattlery/core/internal/hook"
)

// shapeCost is what comparing a byte of a definition costs of a Set's budget.
const shapeCost = 4

// Change is a definition that means something else, or may, in the later version.
type Change struct {
	Name string
	// Through is the changed definition that this one uses.
	Through string
	// Uses is set where the text is the same and what its names point to is not. Where Through is
	// empty and Uses is not set, the text changed.
	Uses bool
}

// Report is what Diff found.
type Report struct {
	Changes []Change
	// Incomplete is set where part of either version was not read or compared. A definition that
	// is not in Changes is then not known to be unchanged.
	Incomplete bool
}

type shape struct {
	text string
	uses []string
}

// Diff lists the definitions of both versions whose text changed, ignoring white space and comments,
// those whose names point elsewhere, and those that use one of them.
func Diff(before, after *Set) Report {
	old, now := before.shapes(), after.shapes()
	why := map[string]Change{}
	usedBy := map[string][]string{}

	var queue []string

	for _, name := range slices.Sorted(maps.Keys(now)) {
		was, kept := old[name]
		same := was.text == now[name].text

		if kept && (!same || !slices.Equal(was.uses, now[name].uses)) {
			why[name] = Change{Name: name, Through: "", Uses: same}
			queue = append(queue, name)
		}

		for _, used := range now[name].uses {
			usedBy[used] = append(usedBy[used], name)
		}
	}

	spread(why, queue, usedBy, old)

	out := make([]Change, 0, len(why))
	for _, name := range slices.Sorted(maps.Keys(why)) {
		out = append(out, why[name])
	}

	return Report{Changes: out, Incomplete: before.incomplete || after.incomplete}
}

// spread marks every definition of both versions that uses a changed one.
func spread(
	why map[string]Change,
	queue []string,
	usedBy map[string][]string,
	old map[string]shape,
) {
	for next := 0; next < len(queue); next++ {
		for _, user := range usedBy[queue[next]] {
			_, done := why[user]
			if _, kept := old[user]; kept && !done {
				why[user] = Change{Name: user, Through: queue[next], Uses: false}
				queue = append(queue, user)
			}
		}
	}
}

// shapes gives what Diff compares, and reads it once for each Set.
func (s *Set) shapes() map[string]shape {
	if s.shaped != nil {
		return s.shaped
	}

	texts := make(map[string][]string, len(s.all))
	used := map[string][]string{}

	for index := range s.all {
		one := &s.all[index]
		if !s.spend(shapeCost * len(one.def.Text)) {
			break
		}

		code, plain := hook.ReadAntt(one.def.Text)
		used[one.def.Name] = append(used[one.def.Name], s.uses(index, code)...)
		texts[one.def.Name] = append(texts[one.def.Name], tokens(code, plain))
	}

	s.shaped = make(map[string]shape, len(texts))
	for name, parts := range texts {
		uses := used[name]
		slices.Sort(uses)
		s.shaped[name] = shape{text: strings.Join(parts, "\n"), uses: slices.Compact(uses)}
	}

	return s.shaped
}

// uses gives what the names of a definition point to: every definition that one may stand for,
// and for a name that stands for none, the places its imports lead to.
func (s *Set) uses(index int, code string) []string {
	one := &s.all[index]
	_, short, dotted := strings.CutLast(one.def.Name, ".")

	if !dotted {
		short = one.def.Name
	}

	var out []string

	open := false

	for _, name := range equationNames(code, short) {
		places, opened := s.points(index, name)
		out = append(out, places...)
		head, _, _ := strings.Cut(name, ".")
		open = open || opened && !one.imports.explicit(head)
	}

	if open {
		for _, module := range one.imports.open {
			if !s.spend(len(module)) {
				break
			}

			out = append(out, "open "+module)
		}
	}

	return out
}

// points is uses for one name, and tells whether it stands for no definition.
func (s *Set) points(index int, name string) ([]string, bool) {
	one := &s.all[index]
	got := s.lookup(&one.imports, one.module, one.scope, name)
	s.incomplete = s.incomplete || got.unsure

	var out []string

	for at := range got.out {
		if at >= 0 && at != index {
			out = append(out, s.all[at].def.Name)
		}
	}

	if len(got.out) > 0 {
		return out, false
	}

	for place := range got.seen {
		out = append(out, "at "+place.module+" "+place.name)
	}

	return out, true
}

// equationNames is names for a definition, where what an equation takes apart is bound in it.
func equationNames(code, short string) []string {
	var out, bound []string

	from, pos := 0, 0

	for text := range strings.Lines(code) {
		rest, ok := strings.CutPrefix(strings.TrimLeft(text, " \t"), short)
		if ok && equation(strings.TrimLeft(text, " \t"), short) &&
			!strings.HasPrefix(strings.TrimLeft(rest, " \t"), ":") {
			if at, _ := proofStart(rest, 0); at >= 0 {
				out = append(out, names(code[from:pos], bound...)...)
				from, bound = pos, patternNames(rest[:at])
			}
		}

		pos += len(text)
	}

	out = append(out, names(code[from:], bound...)...)
	slices.Sort(out)

	return slices.Compact(out)
}

// patternNames gives the undotted names of an equation's left side, which are its variables.
func patternNames(left string) []string {
	var out []string

	for _, name := range namePattern.FindAllString(typeNote.ReplaceAllString(left, " "), -1) {
		if !strings.Contains(name, ".") {
			out = append(out, name)
		}
	}

	return out
}

// tokens joins the words of a text with one space each, and keeps its strings as they are.
func tokens(code, plain string) string {
	out := make([]byte, 0, len(plain))
	quoted, escaped, gap := false, false, false

	for pos := range len(plain) {
		char := plain[pos]
		quote := opens(char, code[pos], escaped)
		escaped = quoted && !escaped && char == '\\'

		if !quoted && !quote && blank(char) {
			gap = true

			continue
		}

		alone := !quoted && strings.IndexByte("()[]{},;", char) >= 0
		if alone || gap {
			out = append(out, ' ')
		}

		gap = alone

		out = append(out, char)
		quoted = quoted != quote
	}

	return string(out)
}

func opens(char, masked byte, escaped bool) bool {
	return char == '"' && masked == ' ' && !escaped
}

func blank(char byte) bool {
	return strings.IndexByte(" \t\r\n\x00", char) >= 0
}
