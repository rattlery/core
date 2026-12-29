package claims

import (
	"crypto/sha256"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// buildTarget is one call of a BUILD file.
type buildTarget struct {
	pkg, name, rule, bzl string
	// refs are the texts of its arguments, which name the targets and files it rests on.
	refs     []string
	from, to int
	digest   [sha256.Size]byte
	test     bool
	open     bool
}

type buildGraph struct {
	packages map[string]bool
	byLabel  map[string]int
	// used are the files that some target names, needed those a library needs.
	used    map[string]bool
	needed  map[string]bool
	reached []bool
	// invoked maps a .bzl file to the targets that call what it defines.
	invoked map[string][]int
	targets []buildTarget
}

func newGraph() buildGraph {
	return buildGraph{
		packages: map[string]bool{}, byLabel: map[string]int{}, used: map[string]bool{},
		needed: map[string]bool{}, reached: nil, invoked: map[string][]int{}, targets: nil,
	}
}

func (g *buildGraph) named(file string) bool { return g.used[file] }

func labelOf(pkg, name string) string { return pkg + ":" + name }

// target notes the call at of a BUILD file.
func (r *codeReader) target(rel string, file *starFile, pos int, digest [sha256.Size]byte) {
	rule := file.words[pos].text
	if rule == wordLoad || valueCall(rule) || rule == packageRule {
		return
	}

	args := r.arguments(file, pos+1)
	out := buildTarget{
		pkg: folderPath(rel), name: "", rule: rule, refs: nil, from: pos, to: file.match[pos+1],
		digest: digest, bzl: file.loads[rule], test: strings.HasSuffix(rule, "_test"), open: false,
	}

	r.readTarget(rel, file, &out, args)

	if _, set := args[attrSources]; !set && rattleRule(rule) {
		out.refs = append(out.refs, "src/**")
	}

	slices.Sort(out.refs)

	if from := r.stars[out.bzl]; from != nil && from.libraries {
		r.allLibrary = true
	}

	r.register(file, &out, args)
}

func (r *codeReader) readTarget(
	rel string,
	file *starFile,
	out *buildTarget,
	args map[string]span,
) {
	for key, got := range args {
		texts, open := r.strings(file, got)

		switch key {
		case attrName:
			if len(texts) == 1 && !open {
				out.name = texts[0]
			}
		case attrTestOnly:
			out.test = out.test || file.is(got.from, pyTrue)
		case attrSeen, attrTags, attrEnv:
		default:
			out.refs = append(out.refs, texts...)
			out.open = out.open || open

			r.builtBy(rel, file, key, got)
		}
	}
}

// register keeps the target under its name, its outputs and the .bzl file it calls.
func (r *codeReader) register(file *starFile, out *buildTarget, args map[string]span) {
	idx := len(r.graph.targets)
	r.graph.targets = append(r.graph.targets, *out)

	if out.bzl != "" {
		r.graph.invoked[out.bzl] = append(r.graph.invoked[out.bzl], idx)
	}

	if out.name != "" {
		r.graph.byLabel[labelOf(out.pkg, out.name)] = idx
	}

	for _, key := range outputKeys() {
		if got, ok := args[key]; ok {
			texts, _ := r.strings(file, got)
			for _, made := range texts {
				r.graph.byLabel[labelOf(out.pkg, ownName(made))] = idx
			}
		}
	}
}

func outputKeys() []string { return []string{"outs", "out"} }

// builtBy says where a list of what is built comes from a function, which nothing here runs.
func (r *codeReader) builtBy(rel string, file *starFile, key string, value span) {
	lists := []string{
		attrSources,
		attrDeps,
		attrForeign,
		attrRustForeign,
		"hdrs",
		"linkopts",
		"tools",
	}
	if !slices.Contains(lists, key) {
		return
	}

	for pos := value.from; pos < value.end; pos++ {
		if isIdent(file.words[pos]) && file.is(pos+1, "(") && !valueCall(file.words[pos].text) {
			r.miss(rel, file.words[pos].line, "a list built by a function")

			return
		}
	}
}

type walkGraph struct {
	// patterns are the globs of each package that were matched.
	patterns map[string]bool
	todo     []int
	// library says that what is followed now is needed by a library.
	library bool
}

// resolve follows the labels from the libraries, then from everything else to what it uses.
func (r *codeReader) resolve() {
	r.graph.reached = make([]bool, len(r.graph.targets))
	walk := &walkGraph{patterns: map[string]bool{}, todo: nil, library: true}
	r.roots(walk)

	for next := 0; next < len(walk.todo) && !r.outOfTime("."); next++ {
		r.visitTarget(walk, walk.todo[next])
	}

	clear(walk.patterns)

	walk.library = false

	for idx := range r.graph.targets {
		if !r.graph.reached[idx] {
			r.visitTarget(walk, idx)
		}
	}
}

// roots marks what a user can depend on.
func (r *codeReader) roots(walk *walkGraph) {
	libraries := slices.ContainsFunc(r.graph.targets, func(one buildTarget) bool {
		return one.rule == libraryRule && !one.test
	})
	// Without a library that is written out, anything but a test may be one.
	r.allLibrary = r.allLibrary || !libraries

	for idx := range r.graph.targets {
		one := &r.graph.targets[idx]
		if !one.test && (one.rule == libraryRule || r.allLibrary) {
			r.graph.reached[idx] = true
			walk.todo = append(walk.todo, idx)
		}
	}
}

func (r *codeReader) visitTarget(walk *walkGraph, idx int) {
	one := &r.graph.targets[idx]
	// A label that cannot be followed may name anything.
	r.allLibrary = r.allLibrary || walk.library && one.open

	for _, ref := range one.refs {
		for _, word := range strings.FieldsFunc(ref, labelBreak) {
			r.reference(walk, one.pkg, word)
		}
	}
}

func labelBreak(char rune) bool { return strings.ContainsRune(" \t\r\n()'\"$;&|<>=,{}", char) }

// split splits a label that a target of the package pkg writes into package and name.
func (r *codeReader) split(pkg, word string) splitName {
	rest, ok := strings.CutPrefix(word, "//")
	if !ok {
		return splitName{folder: pkg, name: strings.TrimPrefix(word, ":")}
	}

	folder, name, colon := strings.Cut(rest, ":")
	if !colon {
		name = path.Base(rest)
	}

	return splitName{folder: path.Join(r.base(pkg), folder), name: name}
}

type splitName struct{ folder, name string }

func (t splitName) label() string { return labelOf(t.folder, t.name) }

func (r *codeReader) reference(walk *walkGraph, pkg, word string) {
	word = ownLabel(word)
	if strings.HasPrefix(word, "@") || strings.HasPrefix(word, "-") || word == "" {
		return
	}

	named := r.split(pkg, word)
	if strings.Contains(named.name, "*") {
		r.matching(walk, named.folder, named.name)

		return
	}

	if idx, ok := r.graph.byLabel[named.label()]; ok {
		r.follows(walk, idx)

		return
	}

	file := path.Join(named.folder, named.name)
	if _, there := r.files[file]; there {
		r.use(file, walk.library)

		return
	}

	if walk.library && mustExist(word, named.name) {
		r.allLibrary = true
	}
}

// follows queues a target that a library needs.
func (r *codeReader) follows(walk *walkGraph, idx int) {
	if walk.library && !r.graph.reached[idx] {
		r.graph.reached[idx] = true
		walk.todo = append(walk.todo, idx)
	}
}

// mustExist tells whether a word is written as a label of this package, so that one must be found.
func mustExist(word, name string) bool {
	written := strings.HasPrefix(word, "//") || strings.HasPrefix(word, ":")

	return written && !strings.HasPrefix(name, "__") && name != "all"
}

func (r *codeReader) use(file string, library bool) {
	r.graph.used[file] = true
	r.graph.needed[file] = r.graph.needed[file] || library
}

// matching marks the files that a glob of the package takes.
func (r *codeReader) matching(walk *walkGraph, pkg, pattern string) {
	key := pkg + "\x00" + pattern
	if walk.patterns[key] || !r.spend(len(r.names)) {
		return
	}

	walk.patterns[key] = true
	wanted := globs([]string{pattern})
	prefix := ""

	if pkg != "" {
		prefix = pkg + "/"
	}

	from, _ := slices.BinarySearch(r.names, prefix)

	for _, file := range r.names[from:] {
		rel, under := strings.CutPrefix(file, prefix)
		if !under {
			break
		}

		if wanted.MatchString(rel) {
			r.use(file, walk.library)
		}
	}
}

// where tells whether a library needs what was found, and gives a command its hash.
func (r *codeReader) where(one *found) string {
	library := r.allLibrary || r.needs(one)

	if one.hit.Step != "" || one.bzl != "" || one.target >= 0 {
		one.hit.Hash = r.hash(one)
	}

	if library {
		return InLibrary
	}

	return Elsewhere
}

func (r *codeReader) needs(one *found) bool {
	switch {
	case one.bzl != "":
		calls := r.graph.invoked[one.bzl]

		return len(calls) == 0 || slices.ContainsFunc(calls, r.isReached)
	case one.target >= 0:
		return r.isReached(one.target)
	case one.source == "":
		return true
	default:
		return r.graph.needed[one.source]
	}
}

func (r *codeReader) isReached(idx int) bool { return r.graph.reached[idx] }

// stepFiles gathers what the hash of a step covers.
type stepFiles struct {
	seen   map[string]bool
	queued map[int]bool
	todo   []int
	parts  [][sha256.Size]byte
}

func (s *stepFiles) add(idx int) {
	if !s.queued[idx] {
		s.queued[idx] = true
		s.todo = append(s.todo, idx)
	}
}

// hash covers the step, the .bzl files it comes from and the files it names.
func (r *codeReader) hash(one *found) string {
	step := &stepFiles{seen: map[string]bool{}, queued: map[int]bool{}, todo: nil, parts: nil}

	if one.bzl != "" {
		r.loaded(one.bzl, step)

		for _, idx := range r.graph.invoked[one.bzl] {
			step.add(idx)
		}
	} else if one.target >= 0 {
		step.add(one.target)
	}

	for next := 0; next < len(step.todo) && r.spend(1); next++ {
		target := &r.graph.targets[step.todo[next]]
		step.parts = append(step.parts, target.digest)

		if target.bzl != "" {
			r.loaded(target.bzl, step)
		}

		for _, ref := range target.refs {
			for _, word := range strings.FieldsFunc(ref, labelBreak) {
				r.covered(step, target.pkg, word)
			}
		}
	}

	return hashOf(step.parts...)
}

// covered adds what one word of a target names to the step.
func (r *codeReader) covered(step *stepFiles, pkg, word string) {
	word = ownLabel(word)
	if idx, ok := r.graph.byLabel[r.split(pkg, word).label()]; ok {
		step.add(idx)

		return
	}

	file := path.Join(pkg, strings.TrimPrefix(word, ":"))
	if rest, ok := strings.CutPrefix(word, "//"); ok {
		file = labelPath(r.base(pkg), rest)
	}

	if _, there := r.files[file]; there && !step.seen[file] && r.spend(1) {
		step.seen[file] = true
		step.parts = append(step.parts, r.fileDigest(file))
	}
}

// loaded adds a .bzl file and all it loads from the package.
func (r *codeReader) loaded(rel string, step *stepFiles) {
	file := r.stars[rel]
	if file == nil || step.seen[rel] || !r.spend(1) {
		return
	}

	step.seen[rel] = true
	step.parts = append(step.parts, file.digest)

	names := make([]string, 0, len(file.loads))
	for _, from := range file.loads {
		names = append(names, from)
	}

	slices.Sort(names)

	for _, from := range slices.Compact(names) {
		r.loaded(from, step)
	}
}

// fileDigest is the digest of the bytes of a file, read once.
func (r *codeReader) fileDigest(rel string) [sha256.Size]byte {
	if got, ok := r.digests[rel]; ok {
		return got
	}

	sum := sha256.New()

	file, err := os.Open(filepath.Join(r.root, filepath.FromSlash(rel)))
	if err == nil {
		_, err = io.Copy(sum, io.LimitReader(file, maxSource))
		if closed := file.Close(); err == nil {
			err = closed
		}
	}

	if err != nil || r.files[rel] > maxSource {
		r.miss(rel, 0, "a file that a step names cannot be read whole")
	}

	out := [sha256.Size]byte(sum.Sum(nil))
	r.digests[rel] = out

	return out
}
