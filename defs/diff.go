package defs

import (
	"maps"
	"slices"
	"strings"

	"github.com/rattlery/core/claims"
)

// Change is a definition that means something else in the later version.
type Change struct {
	Name string
	// Through is the changed definition that this one uses, and empty where its own text changed.
	Through string
}

type shape struct {
	text string
	uses []string
}

// Diff lists the definitions of both versions whose text changed, ignoring white space and comments,
// and those that use one of them.
func Diff(before, after *Set) []Change {
	old, now := before.shapes(), after.shapes()
	why := map[string]string{}
	usedBy := map[string][]string{}

	var queue []string

	for _, name := range slices.Sorted(maps.Keys(now)) {
		was, kept := old[name]
		if kept && (was.text != now[name].text || !slices.Equal(was.uses, now[name].uses)) {
			why[name] = ""
			queue = append(queue, name)
		}

		for _, used := range now[name].uses {
			usedBy[used] = append(usedBy[used], name)
		}
	}

	spread(why, queue, usedBy, old)

	out := make([]Change, 0, len(why))
	for _, name := range slices.Sorted(maps.Keys(why)) {
		out = append(out, Change{Name: name, Through: why[name]})
	}

	return out
}

// spread marks every definition of both versions that uses a changed one.
func spread(
	why map[string]string,
	queue []string,
	usedBy map[string][]string,
	old map[string]shape,
) {
	for next := 0; next < len(queue); next++ {
		for _, user := range usedBy[queue[next]] {
			_, done := why[user]
			if _, kept := old[user]; kept && !done {
				why[user] = queue[next]
				queue = append(queue, user)
			}
		}
	}
}

func (s *Set) shapes() map[string]shape {
	texts := make(map[string][]string, len(s.all))
	used := map[string][]string{}

	for index := range s.all {
		one := &s.all[index]
		code, plain := claims.ReadAntt(one.def.Text)

		for _, name := range names(code) {
			at, ok := s.lookup(&one.module.imports, one.module, one.scope, name)
			if ok && at != index {
				used[one.def.Name] = append(used[one.def.Name], s.all[at].def.Name)
			}
		}

		texts[one.def.Name] = append(texts[one.def.Name], tokens(code, plain))
	}

	out := make(map[string]shape, len(texts))
	for name, parts := range texts {
		uses := used[name]
		slices.Sort(uses)
		out[name] = shape{text: strings.Join(parts, "\n"), uses: slices.Compact(uses)}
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
