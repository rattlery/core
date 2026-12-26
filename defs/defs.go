// Package defs reads the definitions in the AnTT files of one package version.
package defs

import (
	"bytes"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/rattlery/core/claims"
)

// The sizes beyond which Read skips and says so.
const (
	MaxFileBytes  = 1 << 20
	MaxTotalBytes = 16 << 20
	MaxDefs       = 50000
)

// The kinds of a definition.
const (
	KindDef       = "def"
	KindAbbrev    = "abbrev"
	KindStructure = "structure"
	KindInductive = "inductive"
	KindTheorem   = "theorem"
)

const (
	root      = "Rattle"
	specsDir  = "specs"
	lemmasDir = "lemmas"
	proofsDir = "proofs"
	rootFile  = "Lib"
)

// Def is one definition. A theorem has its statement as Text, without the proof.
type Def struct {
	Name  string
	Kind  string
	File  string
	Text  string
	First int
	Last  int
}

type found struct {
	scope  []string
	module *module
	// members are the constructors of a data type and the fields of a record.
	members map[string]bool
	def     Def
}

type module struct {
	names   map[string]int
	subs    map[string]bool
	imports imports
}

// Set holds the definitions of one package version.
type Set struct {
	modules map[string]*module
	libs    map[string][]string
	builds  []string
	all     []found
	current string
	Skipped []string
}

// Read takes the files of one package version, each path with slashes.
func Read(files map[string][]byte) *Set {
	set := &Set{
		modules: map[string]*module{}, libs: map[string][]string{},
		builds: nil, all: nil, current: "", Skipped: nil,
	}
	paths := slices.Sorted(maps.Keys(files))
	set.libraries(files, paths)

	total := 0

	for _, file := range paths {
		if path.Ext(file) != ".antt" {
			continue
		}

		raw := files[file]

		switch {
		case len(raw) > MaxFileBytes || total+len(raw) > MaxTotalBytes:
			set.skip(file, "it is too large")
		case !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0:
			set.skip(file, "it is not text")
		case len(set.all) >= MaxDefs:
			set.skip(file, "the package has too many definitions")
		default:
			total += len(raw)
			set.file(file, string(raw))
		}
	}

	return set
}

// Defs gives every definition, in the order of the files.
func (s *Set) Defs() []Def {
	out := make([]Def, len(s.all))
	for at := range s.all {
		out[at] = s.all[at].def
	}

	return out
}

func (s *Set) skip(file, why string) {
	s.Skipped = append(s.Skipped, fmt.Sprintf("%q was not read: %s", file, why))
}

func (s *Set) libraries(files map[string][]byte, paths []string) {
	declared := map[string]int{}

	for _, file := range paths {
		base := path.Base(file)
		if base != "BUILD.bazel" && base != "BUILD" {
			continue
		}

		dir := path.Dir(file)
		if len(files[file]) > MaxFileBytes {
			s.skip(file, "it is too large")

			continue
		}

		s.builds = append(s.builds, dir)
		names := claims.LibraryNames(string(files[file]))
		slices.Sort(names)

		for _, name := range slices.Compact(names) {
			s.libs[dir] = append(s.libs[dir], name)
			declared[name]++
		}
	}

	// Two folders may declare one name. Each then keeps its own, and no import reaches it.
	for dir, names := range s.libs {
		for at, name := range names {
			if declared[name] > 1 {
				names[at] = name + "@" + dir
			}
		}

		s.libs[dir] = names
	}
}

// home gives the nearest folder above a file that has a BUILD file.
func (s *Set) home(file string) (string, bool) {
	for dir := path.Dir(file); ; dir = path.Dir(dir) {
		if slices.Contains(s.builds, dir) {
			return dir, true
		}

		if dir == "." || dir == "/" {
			return "", false
		}
	}
}

// moduleNames gives the names under which other files reach a file, the first being its own.
func (s *Set) moduleNames(file string) []string {
	stem := strings.TrimSuffix(file, ".antt")

	dir, ok := s.home(file)
	if !ok || len(s.libs[dir]) == 0 {
		return []string{strings.ReplaceAll(stem, "/", ".")}
	}

	if dir != "." {
		stem = strings.TrimPrefix(stem, dir+"/")
	}

	parts := strings.Split(stem, "/")
	// Rattle's rules mount lemmas/ as specs/Lemmas and proofs/ as crate/proofs.
	switch parts[0] {
	case lemmasDir:
		parts = append([]string{specsDir, "Lemmas"}, parts[1:]...)
	case proofsDir:
		parts = append([]string{"crate"}, parts...)
	default:
	}

	if parts[len(parts)-1] == rootFile {
		parts = parts[:len(parts)-1]
	}

	out := make([]string, 0, len(s.libs[dir]))
	for _, lib := range s.libs[dir] {
		out = append(out, strings.Join(append([]string{root, lib}, parts...), "."))
	}

	return out
}
