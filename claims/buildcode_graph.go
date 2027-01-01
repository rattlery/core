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

type buildTarget struct {
	own    map[string]bool
	pkg    string
	name   string
	rule   string
	bzl    string
	refs   []string
	from   int
	to     int
	digest [sha256.Size]byte
	test   bool
	open   bool
}

type buildGraph struct {
	packages map[string]bool
	byLabel  map[string]int
	used     map[string]bool
	needed   map[string]bool
	reached  []bool
	invoked  map[string][]int
	targets  []buildTarget
}

func newGraph() buildGraph {
	return buildGraph{
		packages: map[string]bool{}, byLabel: map[string]int{}, used: map[string]bool{},
		needed: map[string]bool{}, reached: nil, invoked: map[string][]int{}, targets: nil,
	}
}

func (g *buildGraph) named(file string) bool { return g.used[file] }

func labelOf(pkg, name string) string { return pkg + ":" + name }

func (r *codeReader) target(rel string, file *starFile, pos int, digest [sha256.Size]byte) {
	rule := file.words[pos].text
	if rule == wordLoad || valueCall(rule) || rule == packageRule {
		return
	}

	args := r.arguments(file, pos+1)
	out := buildTarget{
		pkg: folderPath(rel), name: "", rule: rule, refs: nil, from: pos, to: file.match[pos+1],
		digest: digest, bzl: file.loads[rule], test: strings.HasSuffix(rule, "_test"), open: false,
		own: r.ownSources(file, rule, args),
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
			out.open = out.open || unknownFiles(key, open)

			r.builtBy(rel, file, key, got)
		}
	}
}

func unknownFiles(key string, open bool) bool {
	return open && slices.Contains(fileAttributes(), key)
}

// The attributes of Rattle's, Rust's and C's rules that name files or targets, but for those of tests only.
func fileAttributes() []string {
	return []string{
		attrSources,
		attrDeps,
		attrForeign,
		attrRustForeign,
		attrRoot,
		attrSpecs,
		attrProofs,
		attrLinkOpts,
		"actual",
		"additional_compiler_inputs",
		"additional_linker_inputs",
		"aliases",
		"compile_data",
		"crate",
		"crate_root",
		"data",
		"dynamic_deps",
		"harness",
		"hdrs",
		"image",
		"implementation_deps",
		"interface_library",
		"io_harness",
		"link_deps",
		"linker_script",
		"logic",
		"proc_macro_deps",
		"profile",
		"rustc_env_files",
		"shared_library",
		"shims",
		"static_library",
		"textual_hdrs",
		"tools",
		"win_def_file",
		"with_tests",
	}
}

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

func (r *codeReader) builtBy(rel string, file *starFile, key string, value span) {
	if !slices.Contains(fileAttributes(), key) {
		return
	}

	for pos := value.from; pos < value.end; pos++ {
		if other, ok := r.otherwise(file, pos, value.end); ok {
			pos = other

			continue
		}

		if isIdent(file.words[pos]) && file.is(pos+1, "(") && !valueCall(file.words[pos].text) {
			r.miss(
				rel,
				file.words[pos].line,
				"this line makes a file list with code, so we could not read which files are in it",
			)

			return
		}
	}
}

type walkGraph struct {
	patterns map[string]bool
	todo     []int
	library  bool
}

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
		if r.outOfTime(".") {
			return
		}

		if !r.graph.reached[idx] {
			r.visitTarget(walk, idx)
		}
	}
}

func (r *codeReader) roots(walk *walkGraph) {
	libraries := slices.ContainsFunc(r.graph.targets, func(one buildTarget) bool {
		return one.rule == libraryRule && !one.test
	})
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
	r.allLibrary = r.allLibrary || walk.library && one.open

	for _, ref := range one.refs {
		if !r.spendText(len(ref)) {
			return
		}

		for word := range strings.FieldsFuncSeq(ref, labelBreak) {
			if !r.spendText(len(word) + wordCost) {
				return
			}

			r.reference(walk, one.pkg, word)
		}
	}
}

func labelBreak(char rune) bool { return strings.ContainsRune(" \t\r\n()'\"$;&|<>=,{}", char) }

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

	if walk.library && mustExist(word, named.name) && r.hasBuild(named.folder) {
		r.allLibrary = true
	}
}

func (r *codeReader) follows(walk *walkGraph, idx int) {
	if walk.library && !r.graph.reached[idx] {
		r.graph.reached[idx] = true
		walk.todo = append(walk.todo, idx)
	}
}

// A label into a folder with no BUILD file names nothing that could be built.
func (r *codeReader) hasBuild(folder string) bool {
	return slices.ContainsFunc(
		buildNames(),
		func(name string) bool { return r.has(path.Join(folder, name)) },
	)
}

func (r *codeReader) has(file string) bool {
	_, there := r.files[file]

	return there
}

func mustExist(word, name string) bool {
	written := strings.HasPrefix(word, "//") || strings.HasPrefix(word, ":")

	return written && !strings.HasPrefix(name, "__") && name != "all"
}

func (r *codeReader) use(file string, library bool) {
	r.graph.used[file] = true
	r.graph.needed[file] = r.graph.needed[file] || library
}

func (r *codeReader) matching(walk *walkGraph, pkg, pattern string) {
	key := pkg + "\x00" + pattern
	if walk.patterns[key] || !r.spend(1) {
		return
	}

	walk.patterns[key] = true

	for _, file := range r.globbed(pkg, pattern) {
		r.use(file, walk.library)
	}
}

func (r *codeReader) where(one *found) string {
	if r.allLibrary || r.neededBy(one) {
		return InLibrary
	}

	return Elsewhere
}

func (r *codeReader) neededBy(one *found) bool {
	switch {
	case one.bzl != "":
		return r.bzlNeeded(one.bzl)
	case one.target >= 0:
		return r.graph.reached[one.target]
	case one.source == "":
		return true
	default:
		return r.graph.needed[one.source]
	}
}

func (r *codeReader) bzlNeeded(bzl string) bool {
	if got, ok := r.needs[bzl]; ok {
		return got
	}

	called, out := false, false

	for _, user := range r.usersOf(bzl) {
		for _, idx := range r.graph.invoked[user] {
			if !r.spend(1) {
				return true
			}

			called, out = true, out || r.graph.reached[idx]
		}
	}

	r.needs[bzl] = out || !called

	return r.needs[bzl]
}

func (r *codeReader) usersOf(bzl string) []string {
	if r.users == nil {
		r.users = map[string][]string{}

		for _, rel := range r.names {
			if file := r.stars[rel]; file != nil && path.Ext(rel) == bzlExt {
				for _, from := range file.loaded() {
					r.users[from] = append(r.users[from], rel)
				}
			}
		}
	}

	out := []string{bzl}
	seen := map[string]bool{bzl: true}

	for next := 0; next < len(out); next++ {
		for _, user := range r.users[out[next]] {
			if !r.spend(1) {
				return out
			}

			if !seen[user] {
				seen[user] = true
				out = append(out, user)
			}
		}
	}

	return out
}

func (s *starFile) loaded() []string {
	names := make([]string, 0, len(s.loads))
	for _, from := range s.loads {
		names = append(names, from)
	}

	slices.Sort(names)

	return slices.Compact(names)
}

type stepFiles struct {
	seen  map[string]bool
	all   map[int]bool
	todo  []stepItem
	parts [][sha256.Size]byte
}

type stepItem struct {
	idx int
	all bool
}

func (s *stepFiles) add(item stepItem) {
	if had, queued := s.all[item.idx]; !queued || item.all && !had {
		s.all[item.idx] = item.all
		s.todo = append(s.todo, item)
	}
}

func (r *codeReader) hash(one *found) string {
	step := &stepFiles{seen: map[string]bool{}, all: map[int]bool{}, todo: nil, parts: nil}

	if one.bzl != "" {
		for _, user := range r.usersOf(one.bzl) {
			r.loaded(user, step)

			for _, idx := range r.graph.invoked[user] {
				if !r.spend(1) {
					break
				}

				step.add(stepItem{idx: idx, all: false})
			}
		}
	} else if one.target >= 0 {
		step.add(stepItem{idx: one.target, all: false})
	}

	for next := 0; next < len(step.todo) && r.spend(1); next++ {
		r.stepTarget(step, step.todo[next])
	}

	return hashOf(step.parts...)
}

func (r *codeReader) stepTarget(step *stepFiles, item stepItem) {
	target := &r.graph.targets[item.idx]
	all := item.all || target.own == nil
	step.parts = append(step.parts, target.digest)

	if target.bzl != "" {
		r.loaded(target.bzl, step)
	}

	for _, ref := range target.refs {
		if !r.spendText(len(ref)) {
			return
		}

		for word := range strings.FieldsFuncSeq(ref, labelBreak) {
			if !r.spendText(len(word) + wordCost) {
				return
			}

			r.covered(step, target.pkg, word, stepRef{all: all, own: !item.all && target.own[ref]})
		}
	}
}

type stepRef struct{ all, own bool }

func (r *codeReader) covered(step *stepFiles, pkg, word string, ref stepRef) {
	word = ownLabel(word)
	named := r.split(pkg, word)

	if idx, ok := r.graph.byLabel[named.label()]; ok {
		step.add(stepItem{idx: idx, all: ref.all})

		return
	}

	if strings.Contains(named.name, "*") {
		for _, file := range r.globbed(named.folder, named.name) {
			if !r.spend(1) {
				return
			}

			r.stepFile(step, file, ref)
		}

		return
	}

	file := path.Join(pkg, strings.TrimPrefix(word, ":"))
	if rest, ok := strings.CutPrefix(word, "//"); ok {
		file = labelPath(r.base(pkg), rest)
	}

	r.stepFile(step, file, ref)
}

func (r *codeReader) stepFile(step *stepFiles, file string, ref stepRef) {
	if ref.own && rustSource(file) {
		return
	}

	if _, there := r.files[file]; there && !step.seen[file] && r.spend(1) {
		step.seen[file] = true
		step.parts = append(step.parts, r.fileDigest(file))
	}
}

func (r *codeReader) loaded(rel string, step *stepFiles) {
	file := r.stars[rel]
	if file == nil || step.seen[rel] || !r.spend(1) {
		return
	}

	step.seen[rel] = true
	step.parts = append(step.parts, file.digest)

	for _, from := range file.loaded() {
		r.loaded(from, step)
	}
}

func (r *codeReader) fileDigest(rel string) [sha256.Size]byte {
	if got, ok := r.digests[rel]; ok {
		return got
	}

	sum := sha256.New()

	r.hashed += min(r.files[rel], maxSource)
	if r.hashed > maxAllSource {
		r.ranOut(rel, "too much to compare, so this and more was not read")

		return [sha256.Size]byte(sum.Sum(nil))
	}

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
