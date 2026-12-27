package defs

import (
	"slices"
	"strings"
)

// pathEnd is where a path ends that stands after "use" or "from".
const pathEnd = 2

// bringing is one name that an import line brings, or with "*" as its name all of a module.
type bringing struct {
	as, path, levels string
	// item is set for a name in the list of a "from" line.
	item bool
}

func (b bringing) text() string {
	if b.as == glob {
		return "from " + b.path + b.levels + " use *"
	}

	return "use " + b.path + b.levels + " as " + b.as
}

// bring reads "use a.b.c {levels} as d", "from a.b {levels} use c, d.e as f" and "from a.b use *".
func bring(words []token, base string) ([]bringing, bool) {
	if len(words) < pathEnd || !dotted(words[1].text) {
		return nil, false
	}

	size := pathEnd + levels(words[pathEnd:])
	given := strings.Join(append([]string{""}, texts(words[pathEnd:size])...), " ")
	path, rest := absolute(words[1].text, base), texts(words[size:])

	switch {
	case words[0].text == wordUse:
		one, valid := named(words[1].text, rest)
		one.path, one.levels = path, given

		return []bringing{one}, valid
	case len(rest) == 0 || rest[0] != wordUse:
		return nil, false
	case slices.Equal(rest[1:], []string{glob}):
		return []bringing{{as: glob, path: path, levels: given, item: true}}, true
	default:
		return listed(path, given, strings.Join(rest[1:], " "))
	}
}

func listed(path, given, list string) ([]bringing, bool) {
	var out []bringing

	for entry := range strings.SplitSeq(list, " ,") {
		parts := strings.Fields(entry)
		if len(parts) == 0 {
			continue
		}

		one, valid := named(parts[0], parts[1:])
		if !valid {
			return nil, false
		}

		one.path, one.levels, one.item = path+"."+parts[0], given, true
		out = append(out, one)
	}

	return out, len(out) > 0
}

// named reads what may follow a path, which is nothing or "as" and a name.
func named(path string, rest []string) (bringing, bool) {
	name := path[strings.LastIndex(path, ".")+1:]
	valid := len(rest) == 0

	if len(rest) == 2 && rest[0] == wordAs {
		name, valid = rest[1], true
	}

	return bringing{
		as:     name,
		path:   "",
		levels: "",
		item:   false,
	}, valid && dotted(path) &&
		plain(name)
}

func dotted(path string) bool {
	// Every import of a list repeats the path before it.
	if len(path) > maxWord {
		return false
	}

	for part := range strings.SplitSeq(path, ".") {
		if !plain(part) {
			return false
		}
	}

	return true
}

// absolute reads a module that is not in a library as one below base, and "crate" as the library
// of base.
func absolute(module, base string) string {
	head, _, _ := strings.Cut(module, ".")
	if below, mounted := strings.CutPrefix(base, root+"."); mounted && head == "crate" {
		library, _, _ := strings.Cut(below, ".")

		return root + "." + library + "." + module
	}

	if base == "" || strings.HasPrefix(head, root) || head == "std" || head == "native" ||
		head == "Prim" {
		return module
	}

	return base + "." + module
}
