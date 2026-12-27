// Package defs reads the definitions in the AnTT files of one package version.
package defs

import (
	"bytes"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	_ "github.com/rattlery/core/claims" // fills the hooks
	"github.com/rattlery/core/internal/hook"
)

// The sizes beyond which Read skips and says so. MaxTotalBytes counts AnTT and BUILD files, and
// MaxDefs counts imports and what was not understood too.
const (
	MaxFileBytes  = 1 << 20
	MaxTotalBytes = 16 << 20
	MaxDefs       = 50000
)

const (
	// budget is the steps, about one for each byte looked at, that one Set may take in all.
	budget = 1 << 27
	// buildCost and fileCost are what parsing a BUILD byte and taking up a file cost of it.
	buildCost = 8
	fileCost  = 256
	// wordCost bounds the memory that the words of the definitions take.
	wordCost = 64
	// maxShown bounds the bytes of the names, heads and statements of all definitions.
	maxShown = 16 << 20
)

// The kinds of a definition.
const (
	KindDef       = "def"
	KindAbbrev    = "abbrev"
	KindStructure = "structure"
	KindInductive = "inductive"
)

const (
	root      = "Rattle"
	specsDir  = "specs"
	lemmasDir = "lemmas"
	proofsDir = "proofs"
	rootFile  = "Lib"
)

// Def is one definition.
type Def struct {
	Name string
	Kind string
	File string
	Text string
	// Statement is the signature of a definition without its equations, or a whole type.
	Statement string
	// Within are the heads of the blocks around that bind parameters, the outermost first.
	Within []string
	First  int
	Last   int
	Pub    bool
}

// rustWord stands for the Rust source in the words of what is made from it.
const rustWord = "\x00rust"

var (
	ghostName = regexp.MustCompile(`\bghost\s+(\w+)`)
	// external finds a label of another repository in a BUILD file.
	external = regexp.MustCompile(`"@[^"\s]+"`)
)

// node is a piece of AnTT that Diff compares: a definition, an import, the head of a block, or
// text that the reader does not understand.
type node struct {
	text string
	// module is the file it stands in, which alone sees it where pub is not set.
	module string
	// why says what was not understood. It is empty for the rest.
	why string
	// glob is the module of which an import brings everything.
	glob string
	// brings is what a "from" line names, which may be an instance.
	brings string
	// known are the words by which others reach it, and uses the words it mentions. A question
	// mark stands before a word that may be a constructor in a pattern.
	known, uses []string
	def, pub    bool
}

type module struct {
	// names leads to the index of a definition, or to unsure for one that gets no link.
	names map[string]int
	pubs  map[string]string
	// words are those that something in the module may give a meaning.
	words map[string]bool
	// hidden are those that it declares or brings for itself alone.
	hidden map[string]bool
	globs  []string
	// closed is set where nothing in the module gets a link, and opaque where a glob gives none.
	closed, opaque bool
}

// passes tells whether a glob of the module may bring what the module does not declare.
func (m *module) passes() bool {
	return m != nil && (m.opaque || m.closed || len(m.pubs)+len(m.globs) > 0)
}

// Set holds the definitions of one package version. It is not safe for concurrent use.
type Set struct {
	modules   map[string]*module
	libs      map[string][]string
	builds    map[string]bool
	nodes     map[string][]*node
	instances map[string]bool
	ghosts    map[string]bool
	// own counts the folders that declare a library or a binary, by its name.
	own map[string]int
	// declared counts the libraries alone, by their name.
	declared map[string]int
	// outside are the labels of other repositories that the BUILD files name, in order.
	outside []string
	all     []Def
	Skipped []string
	total   int
	left    int
	kept    int
	room    int
	// partial is set where a BUILD file may declare more libraries than were read.
	partial bool
}

// Read takes the files of one package version, each path with slashes. Diff needs the Rust source
// among them, since AnTT may import types that are made from it.
func Read(files map[string][]byte) *Set {
	set := &Set{
		modules: map[string]*module{}, libs: map[string][]string{}, builds: map[string]bool{},
		nodes: map[string][]*node{}, instances: map[string]bool{}, ghosts: map[string]bool{},
		own: map[string]int{}, declared: map[string]int{}, outside: nil, partial: false,
		all: nil, Skipped: nil, total: 0, left: budget, kept: 0, room: maxShown,
	}
	paths := slices.Sorted(maps.Keys(files))
	set.builtFiles(files, paths)

	rust := ""

	for _, file := range paths {
		raw, cost := files[file], len(file)+fileCost

		switch path.Ext(file) {
		case ".rt":
			if set.spend(cost + len(raw)) {
				rust = digest(rust, file, string(raw))

				for _, found := range ghostName.FindAllSubmatch(raw, -1) {
					set.ghosts[string(found[1])] = true
				}
			}
		case ".antt":
			if set.spend(cost) {
				set.antt(file, raw)
			}
		default:
		}
	}

	set.keep(rustWord, &node{
		text: rust, module: "", known: []string{rustWord}, uses: nil,
		why: "", glob: "", brings: "", def: false, pub: true,
	})

	if set.left < 0 {
		set.Skipped = append(set.Skipped, "the package takes too long to read")
	}

	return set
}

// Defs gives every definition, in the order of the files.
func (s *Set) Defs() []Def {
	return slices.Clone(s.all)
}

func (s *Set) antt(file string, raw []byte) {
	switch {
	case !s.fits(raw):
		s.skip(file, "it is too large")
	case !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0:
		s.skip(file, "it is not text")
	case s.kept >= MaxDefs:
		s.skip(file, "the package has too many definitions")
	default:
		if s.room >= 0 {
			s.total += len(raw)
			s.file(file, string(raw))
		}

		if s.room < 0 {
			s.skip(file, "the package shows too much in its definitions")
		}
	}
}

func (s *Set) keep(key string, one *node) {
	s.kept++

	if s.spend(wordCost * (len(one.uses) + len(one.known) + 1)) {
		s.nodes[key] = append(s.nodes[key], one)
	}
}

// show takes what a definition shows from the room of the package.
func (s *Set) show(one *Def) bool {
	s.room -= len(one.Name) + len(one.Statement)

	for _, head := range one.Within {
		s.room -= len(head)
	}

	return s.room >= 0
}

// spend takes steps from the budget, and tells whether any were left.
func (s *Set) spend(steps int) bool {
	s.left -= steps

	return s.left >= 0
}

func (s *Set) fits(raw []byte) bool {
	return len(raw) <= MaxFileBytes && s.total+len(raw) <= MaxTotalBytes
}

func (s *Set) skip(file, why string) {
	s.Skipped = append(s.Skipped, fmt.Sprintf("%q was not read: %s", file, why))
}

func (s *Set) builtFiles(files map[string][]byte, paths []string) {
	for _, file := range paths {
		if !isBuild(file) {
			continue
		}

		dir := path.Dir(file)
		if !s.fits(files[file]) {
			s.skip(file, "it is too large")

			continue
		}

		if !s.spend(buildCost*len(files[file]) + fileCost) {
			break
		}

		s.total += len(files[file])
		s.declare(dir, string(files[file]))
	}

	taken := s.dependencies()

	// Two folders may declare one name, and a folder below the root may declare the name of a
	// dependency. Each then keeps its own, and no import reaches it.
	for dir, names := range s.libs {
		for at, name := range names {
			if s.own[name] > 1 || taken[name] && dir != "." {
				names[at] = name + "@" + dir
			}
		}

		s.libs[dir] = names
	}
}

func isBuild(file string) bool {
	base := path.Base(file)

	return base == "BUILD.bazel" || base == "BUILD"
}

// declare notes what one BUILD file declares and names.
func (s *Set) declare(dir, build string) {
	s.builds[dir] = true

	for _, label := range external.FindAllString(build, -1) {
		s.outside = append(s.outside, strings.Trim(label, `"`))
	}

	found, sure := hook.LibraryNames(build)
	s.partial = s.partial || !sure

	for _, name := range found.Libraries {
		s.declared[name]++
	}

	names := slices.Concat(found.Libraries, found.Binaries)
	slices.Sort(names)

	for _, name := range slices.Compact(names) {
		if long(name) {
			s.partial = true

			continue
		}

		s.libs[dir] = append(s.libs[dir], name)
		s.own[name]++
	}
}

// dependencies puts the outside labels in order and gives the names that they end in.
func (s *Set) dependencies() map[string]bool {
	slices.Sort(s.outside)
	s.outside = slices.Compact(s.outside)
	out := map[string]bool{}

	for _, label := range s.outside {
		out[label[strings.LastIndexAny(label, ":/@")+1:]] = true
	}

	return out
}

// home gives the nearest folder above a file that has a BUILD file.
func (s *Set) home(file string) (string, bool) {
	for dir := path.Dir(file); s.spend(len(dir)); dir = path.Dir(dir) {
		if s.builds[dir] {
			return dir, true
		}

		if dir == "." || dir == "/" {
			break
		}
	}

	return "", false
}

// loose names a file of no library. It is never a name in one, which no import of such a file
// could reach.
func loose(stem string) string {
	name := strings.ReplaceAll(stem, "/", ".")
	if head, _, _ := strings.Cut(name, "."); head == root {
		return "/" + stem
	}

	return name
}

// moduleNames gives the names under which other files reach a file, the first being its own.
func (s *Set) moduleNames(file string) []string {
	stem := strings.TrimSuffix(file, ".antt")

	dir, ok := s.home(file)
	if !ok || len(s.libs[dir]) == 0 {
		return []string{loose(stem)}
	}

	if dir != "." {
		stem = strings.TrimPrefix(stem, dir+"/")
	}

	if !s.spend(len(s.libs[dir]) * (len(stem) + fileCost)) {
		return []string{stem}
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
