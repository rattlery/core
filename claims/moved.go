package claims

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	maxNamePairs  = 1 << 10
	maxMovedPairs = 1 << 16
)

// Moved maps each covers path that is gone to the one path its function moved to, where module
// names were only added to it or only taken from it. A path that more than one other fits is left
// out. declared has the functions of the new version, as Functions gives them: a path among them has
// not moved, and without the list nothing has.
func Moved(before, after, declared []string) map[string]string {
	out := map[string]string{}
	if len(declared) == 0 {
		return out
	}

	was, is := pathSet(before), pathSet(after)
	gone, fresh := only(was, is, pathSet(declared)), only(is, was, nil)
	total := 0

	for key, olds := range gone {
		if pairs := len(olds) * len(fresh[key]); pairs <= maxNamePairs {
			total += pairs
		} else {
			delete(gone, key)
		}
	}

	if total > maxMovedPairs {
		return out
	}

	return pairUp(gone, fresh)
}

func pairUp(gone, fresh map[pathEnds][]movable) map[string]string {
	targets, found, sources := map[string]string{}, map[string]int{}, map[string]int{}

	for key, olds := range gone {
		was, is := split(olds), split(fresh[key])

		for i, old := range was {
			for j, now := range is {
				if nested(old, now) || nested(now, old) {
					targets[olds[i].full] = fresh[key][j].full
					found[olds[i].full]++
					sources[fresh[key][j].full]++
				}
			}
		}
	}

	out := map[string]string{}

	for old, now := range targets {
		if found[old] == 1 && sources[now] == 1 {
			out[old] = now
		}
	}

	return out
}

func split(paths []movable) [][]string {
	out := make([][]string, len(paths))
	for i, one := range paths {
		out[i] = strings.Split(one.modules, "::")
	}

	return out
}

// Functions lists what covers would call each function and lemma in the package folder, also those
// that a build leaves out. It is nil where a source cannot be read to its end.
func Functions(dir, crate string) []string {
	var out []string

	for _, folder := range []struct {
		name string
		exts []string
	}{{srcDir, []string{extRt, extRust}}, {lemmasDir, []string{".antt"}}} {
		for _, rel := range listFiles(filepath.Join(dir, folder.name), folder.exts...) {
			raw, err := os.ReadFile( //nolint:gosec // the package folder
				filepath.Join(dir, folder.name, filepath.FromSlash(rel)),
			)
			if err != nil {
				return nil
			}

			names, whole := declaredIn(folder.name, rel, string(raw))
			if !whole {
				return nil
			}

			if folder.name == lemmasDir {
				rel = lemmasDir + "/" + rel
			}

			for _, name := range names {
				covers := clip(modulePath(crate, rel)+"::"+name, maxName)
				out = append(out, strings.ToValidUTF8(covers, string(utf8.RuneError)))
			}
		}
	}

	slices.Sort(out)

	return slices.Compact(out)
}

func declaredIn(folder, rel, raw string) ([]string, bool) {
	var names []string

	if folder == lemmasDir {
		for _, lemma := range lemmas(raw) {
			names = append(names, lemma.Name)
		}

		return names, true
	}

	read := readRust(withoutPreamble(rel, raw))
	for _, one := range read.functions {
		names = append(names, one.name)
	}

	return names, read.why == ""
}

func pathSet(paths []string) map[string]bool {
	out := make(map[string]bool, len(paths))
	for _, path := range paths {
		out[path] = true
	}

	return out
}

// pathEnds is what a move keeps: the crate, and all from the first segment that is no module name.
type pathEnds struct{ crate, tail string }

type movable struct{ full, modules string }

// only groups the paths that are in from, and in neither other nor kept.
func only(from, other, kept map[string]bool) map[pathEnds][]movable {
	out := map[pathEnds][]movable{}

	for path := range from {
		crate, rest, below := strings.Cut(path, "::")
		if !below || other[path] || kept[path] {
			continue
		}

		tail := rest

		for {
			part, next, more := strings.Cut(tail, "::")
			if !more || !moduleName(part) {
				break
			}

			tail = next
		}

		key := pathEnds{crate: crate, tail: tail}
		out[key] = append(out[key], movable{full: path, modules: rest[:len(rest)-len(tail)]})
	}

	return out
}

func moduleName(part string) bool {
	part = strings.TrimPrefix(part, "r#")

	return part != "" && !strings.ContainsFunc(part, func(char rune) bool {
		return char != '_' && (char < 'a' || char > 'z') && (char < '0' || char > '9')
	})
}

// nested reports whether the parts of short appear in order in those of long.
func nested(short, long []string) bool {
	for _, part := range long {
		if len(short) > 0 && part == short[0] {
			short = short[1:]
		}
	}

	return len(short) == 0
}
