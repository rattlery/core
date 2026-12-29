package claims

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/rattlery/core/internal/hook"
)

const (
	rulesFile    = "@rattle//bazel:rules.bzl"
	rattlePrefix = "@rattle//"
	libraryRule  = "rattle_library"
	testRule     = "rattle_test"
	binaryRule   = "rattle_binary"
	attrName     = "name"
	attrProved   = "proved"
	pyTrue       = "True"

	attrUnproved  = "unproved"
	attrOpenTests = "unproved_tests"
	attrAxioms    = "axioms"

	attrDeps     = "deps"
	attrTestDeps = "test_deps"
	attrFeatures = "crate_features"
	attrOnBuild  = "proves_on_build"
	attrSources  = "srcs"
	attrRoot     = "root"
	attrSpecs    = "specs"
	attrProofs   = "proofs"
	globbed      = "glob"

	attrConstEval   = "const_eval"
	attrSliced      = "sliced"
	attrLarge       = "large"
	attrDepth       = "needs_type_depth"
	attrUsesCore    = "uses_core"
	attrLogic       = "logic"
	attrTestOnly    = "testonly"
	attrSeen        = "visibility"
	attrTags        = "tags"
	attrEnv         = "crate_env"
	attrForeign     = "cc_deps"
	attrRustForeign = "rust_deps"
	packageRule     = "package"
	defaultDepth    = 128

	// The pinned Rattle's own lemmas, checked with no hole and no axiom.
	frontLogic = "@rattle//compiler:front_logic"
	pyFalse    = "False"
	notProved  = "not proved: "
)

var ErrRefused = errors.New("the package could not be checked")

var (
	targetName  = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	packagePath = regexp.MustCompile(
		`^[A-Za-z0-9_+-][A-Za-z0-9_.+-]*(/[A-Za-z0-9_+-][A-Za-z0-9_.+-]*)*$`,
	)
	escapedLoad = regexp.MustCompile(`\bload\s*\([^)]*\\`)
)

type label struct {
	pkg  string
	name string
}

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, args...))
}

// Library is the library that the first memory safety claim covers, passing over those that are
// not proved at all, and the one at the root when no claim names one.
func Library(root string, props []Property) (string, error) {
	for _, prop := range props {
		if isMemorySafe(&prop) && targetName.MatchString(prop.Covers) &&
			!strings.HasPrefix(prop.Scope, notProved) {
			return prop.Covers, nil
		}
	}

	plan, err := Bazel(root)
	if err != nil || !targetName.MatchString(plan.Library) {
		return "", refuse("the claims name no library")
	}

	return plan.Library, nil
}

// Locate plans the build of one library in the Bazel workspace at root, and refuses
// whatever could make that build pass without the Rattle rules proving the library.
func Locate(root, library string, opts ...Options) (Plan, error) {
	found, err := scan(root)
	if err != nil {
		return Plan{}, err
	}

	want, err := found.want(library)
	if err != nil {
		return Plan{}, err
	}

	walk := newClosure(root, map[label]bool{want: true}, opts...)

	plan, err := walk.plan(want)
	if err != nil {
		return Plan{}, err
	}

	if !plan.pkg.proved {
		return Plan{}, refuse("%s sets proved = False, so building it proves nothing", library)
	}

	got, err := walk.foreign(want, dependencySources(opts))
	if err != nil {
		return Plan{}, err
	}

	plan.pkg.foreign, plan.Unchecked = got.found, got.unchecked

	plan.Properties, plan.own = properties(plan.dir, &plan.pkg)
	plan.uncovered = uncovered(found.beside(library))

	return plan, nil
}

// candidate is one declaration of a library, and why it cannot be read when it cannot.
type candidate struct {
	pkg  string
	file string
	why  string
	line int
}

func (c *candidate) place() string {
	return fmt.Sprintf("%s line %d", quoted(c.file, quotedPath), c.line)
}

type libraries struct {
	chosen   map[string]candidate
	refused  map[string]string
	laid     layout
	warnings []string
	// missing names the libraries that are left out, or that may be there unseen.
	missing []string
	// tests are the rattle_test calls that give a crate.
	tests []heldTest
	opts  []Options
}

type heldTest struct {
	pkg, file string
	call      call
}

// keep keeps the tests of a file that give a crate. A file that cannot be read has its own warning.
func (l *libraries) keep(one *held) {
	if one.build.why != "" && one.mentions {
		return
	}

	binaries, aliases := map[string]bool{}, targets(one.build.aliases)

	for _, each := range one.build.calls {
		if each.rule == binaryRule {
			binaries[each.text(attrName)] = true
		}
	}

	for _, each := range one.build.calls {
		_, given := each.args[wordCrate]
		if given && each.rule == testRule && !ofBinary(&each, one.rel, binaries, aliases) {
			l.tests = append(l.tests, heldTest{pkg: one.rel, file: one.file, call: each})
		}
	}
}

// ofBinary tells a test whose crate is a rattle_binary of its own file, maybe through aliases.
func ofBinary(test *call, pkg string, binaries map[string]bool, aliases map[string]string) bool {
	step, parsed := crateOf(test, pkg)

	for followed := 0; parsed && step.pkg == pkg && followed <= maxAliases; followed++ {
		if binaries[step.name] {
			return true
		}

		next, has := aliases[step.name]
		if !has {
			break
		}

		step, parsed = parseLabel(mainRepo(next), pkg)
	}

	return false
}

// untied warns of each test whose crate leads to no library, so that none is dropped unsaid.
func (l *libraries) untied(walk *closure) []string {
	var out []string

	for _, one := range l.tests {
		crate, ok := crateOf(&one.call, one.pkg)
		if ok && (walk.isLibrary(walk.actual(crate)) || walk.silent(crate, one.pkg)) {
			continue
		}

		out = append(out, fmt.Sprintf(
			"%s line %d: the crate of the rattle_test %s leads to no rattle_library, so it is "+
				"not listed as a test",
			quoted(one.file, quotedPath), one.call.line,
			quoted(one.call.text(attrName), quotedName),
		))
	}

	return out
}

// beside names every library of the workspace but this one, and those that may be there unseen.
func (l *libraries) beside(library string) []string {
	out := slices.Clone(l.missing)

	for name := range l.chosen {
		if name != library {
			out = append(out, quoted(name, quotedName))
		}
	}

	return out
}

func (l *libraries) want(library string) (label, error) {
	found, ok := l.chosen[library]
	if ok {
		return label{pkg: found.pkg, name: library}, nil
	}

	if why, known := l.refused[library]; known {
		return label{}, refuse("%s", why)
	}

	return label{}, refuse("0 packages hold a rattle_library named %s", quoted(library, quotedName))
}

// pick claims the one declaration of a name that is nearest to the root, so that a copy kept
// deeper in the folders neither blocks it nor takes its place.
func (l *libraries) pick(name string, all []candidate) {
	first := all[0]
	tied := len(all) > 1 && depth(all[1].pkg) == depth(first.pkg)

	if why := unclaimable(name, all, tied); why != "" {
		l.refuse(name, why)

		return
	}

	l.chosen[name] = first

	for _, other := range all[1:] {
		l.missing = append(l.missing, "another "+quoted(name, quotedName)+" in "+other.place())
		l.warnings = append(l.warnings, fmt.Sprintf(
			"%s: the rattle_library %s is not claimed, the one in %s is",
			other.place(), quoted(name, quotedName), first.place(),
		))
	}
}

func (l *libraries) refuse(name, why string) {
	l.refused[name] = why
	l.missing = append(l.missing, quoted(name, quotedName))
	l.warnings = append(l.warnings, fmt.Sprintf(
		"the rattle_library %s is not claimed: %s", quoted(name, quotedName), why,
	))
}

func depth(pkg string) int {
	if pkg == "" {
		return 0
	}

	return 1 + strings.Count(pkg, "/")
}

// shadowed tells why the declaration of a name nearest to the root may not be what that name
// means: a file in a folder above it may declare a library whose name cannot be read, or an alias
// nearer to the root takes the name elsewhere.
func (l *libraries) shadowed(name string, first candidate, over *overhead) bool {
	if why := over.above(first.pkg); why != "" {
		if !over.told[why] {
			over.told[why] = true
			l.warnings = append(l.warnings, why)
		}

		l.refused[name] = why
		l.missing = append(l.missing, quoted(name, quotedName))

		return true
	}

	for _, one := range over.aliases[name] {
		to, ok := parseLabel(one.said.actual, one.pkg)
		if depth(one.pkg) >= depth(first.pkg) || ok && to == (label{pkg: first.pkg, name: name}) {
			continue
		}

		why := fmt.Sprintf(
			"%s line %d: an alias of this name leads elsewhere",
			quoted(one.file, quotedPath),
			one.said.line,
		)
		l.refuse(name, why)

		return true
	}

	return false
}

const unreadName = "a macro, or a name that cannot be read, may declare any library here, so " +
	"none in the folders below this one is claimed (call rattle_library itself, with the name " +
	"written out)"

// overhead is what BUILD files say about names beside their libraries.
type overhead struct {
	// hidden is the line of each folder where a library may be declared under an unread name.
	hidden  map[string]candidate
	told    map[string]bool
	aliases map[string][]aliased
}

type aliased struct {
	pkg  string
	file string
	said alias
}

func (o *overhead) add(one *held, line int) {
	if line > 0 {
		o.hidden[one.rel] = candidate{pkg: one.rel, file: one.file, why: "", line: line}
	}

	for _, each := range one.build.aliases {
		o.aliases[each.name] = append(
			o.aliases[each.name], aliased{said: each, pkg: one.rel, file: one.file},
		)
	}
}

// above tells of a library that may be hidden in a folder above pkg. One hidden beside pkg has a
// label of its own, and only the libraries of the root have one that names no folder.
func (o *overhead) above(pkg string) string {
	for pkg != "" {
		pkg = above(pkg)
		if from, ok := o.hidden[pkg]; ok {
			return from.place() + ": " + unreadName
		}
	}

	return ""
}

// settle picks the declaration of each name that stands for it.
func (l *libraries) settle(found map[string][]candidate, over *overhead) {
	for _, name := range slices.Sorted(maps.Keys(found)) {
		all := found[name]
		slices.SortStableFunc(all, func(a, b candidate) int { return depth(a.pkg) - depth(b.pkg) })

		if !l.shadowed(name, all[0], over) {
			l.pick(name, all)
		}
	}
}

func unclaimable(name string, all []candidate, tied bool) string {
	first := all[0]

	switch {
	case tied:
		return fmt.Sprintf(
			"%d packages hold a rattle_library named %s, such as %s and %s",
			len(all), quoted(name, quotedName), first.place(), all[1].place(),
		)
	case first.why != "":
		return first.place() + ": " + first.why
	case first.pkg != "" && !packagePath.MatchString(first.pkg):
		return first.place() + ": the library is in a folder Bazel cannot name"
	default:
		return ""
	}
}

func scan(root string) (libraries, error) {
	var walk shipped

	err := filepath.WalkDir(root, func(file string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		rel, err := filepath.Rel(root, file)
		if err != nil {
			return fmt.Errorf("relative path: %w", err)
		}

		rel = filepath.ToSlash(rel)
		if obeyed(rel, entry) {
			return refuse("Bazel would obey the file %s", quoted(rel, quotedPath))
		}

		if entry.IsDir() {
			walk.visit(file, rel)

			return nil
		}

		if walk.inModule(rel) {
			return nil
		}

		return walk.macro(file, rel)
	})
	if err != nil {
		return libraries{}, fmt.Errorf("look for the library: %w", err)
	}

	return walk.claimable(), nil
}

type held struct {
	rel      string
	file     string
	build    parsed
	mentions bool
	sample   bool
}

type shipped struct {
	files   map[string]bzl
	modules []string
	held    []held
	macros  []string
	// aside warns of libraries in folders that are never claimed.
	aside []string
	main  bool
}

func (s *shipped) inModule(rel string) bool {
	return slices.ContainsFunc(s.modules, func(module string) bool {
		return rel == module || strings.HasPrefix(rel, module+"/")
	})
}

func (s *shipped) visit(dir, rel string) {
	_, missing := os.Stat(filepath.Join(dir, "MODULE.bazel"))
	if rel == "." {
		rel = ""
	} else if missing == nil {
		s.modules = append(s.modules, rel)
	}

	found, err := rawBuild(dir)
	if err != nil {
		return
	}

	raw, sample := found.text, isSample(rel)
	one := held{
		rel:      rel,
		file:     path.Join(rel, found.name),
		build:    parseBuild(dir, raw),
		mentions: strings.Contains(raw, libraryRule) || escapedLoad.MatchString(raw),
		sample:   sample,
	}

	if s.inModule(rel) {
		s.aside = append(s.aside, one.unproved("has its own MODULE.bazel")...)

		return
	}

	s.main = s.main || !sample && IsBazel(dir)
	s.held = append(s.held, one)
}

// unproved names the libraries of a file left aside that their author does not prove.
func (h *held) unproved(why string) []string {
	var out []string

	for idx := range h.build.calls {
		if lib := &h.build.calls[idx]; lib.rule == libraryRule && unprovedLibrary(lib) {
			out = append(out, fmt.Sprintf(
				"%s line %d: the rattle_library %s sets proved = False and is not claimed, "+
					"as its folder %s", quoted(h.file, quotedPath), lib.line,
				quoted(lib.text(attrName), quotedName), why,
			))
		}
	}

	return out
}

// unseen names what a file may declare beside the libraries whose names it shows.
func (h *held) unseen(hidden int) []string {
	switch {
	case hidden > 0:
		return []string{fmt.Sprintf(
			"any library that %s may declare by a macro or an unread name, as on line %d",
			quoted(h.file, quotedPath), hidden,
		)}
	case h.build.why != "" && h.mentions:
		return []string{"any library of " + quoted(h.file, quotedPath)}
	default:
		return nil
	}
}

func (s *shipped) claimable() libraries {
	out := libraries{
		chosen:   map[string]candidate{},
		refused:  map[string]string{},
		warnings: s.aside,
		missing:  nil,
		tests:    nil,
		opts:     nil,
		laid:     usualGlob,
	}
	found := map[string][]candidate{}
	over := &overhead{
		hidden: map[string]candidate{}, told: map[string]bool{}, aliases: map[string][]aliased{},
	}

	s.spread()

	for idx := range s.held {
		one := &s.held[idx]
		if one.sample && s.main {
			out.warnings = append(out.warnings, one.unproved("is one for samples")...)

			continue
		}

		if one.build.why != "" && one.mentions {
			out.warnings = append(out.warnings, fmt.Sprintf(
				"%s line %d: %s, so no library of this file is claimed",
				quoted(one.file, quotedPath), one.build.line, one.build.why,
			))
		}

		out.keep(one)

		line := s.hides(one)
		over.add(one, line)
		out.missing = append(out.missing, one.unseen(line)...)

		for name, from := range s.declared(one) {
			found[name] = append(found[name], from)
		}
	}

	out.settle(found, over)

	for _, file := range s.macros {
		out.warnings = append(out.warnings, fmt.Sprintf(
			"%s can declare a %s that no BUILD file shows, and none such is claimed",
			quoted(file, quotedPath),
			libraryRule,
		))
	}

	return out
}

// hides gives the line where a BUILD file may declare a library under a name that cannot be read,
// or 0. A macro can declare one under any name, whatever name it is given.
func (s *shipped) hides(one *held) int {
	if one.build.hidden > 0 {
		return one.build.hidden
	}

	for _, each := range one.build.uses {
		if each.module != "" && s.mayDeclare(each.module, one.rel) {
			return each.line
		}
	}

	return 0
}

// declared gives the libraries that one BUILD file declares, or may declare.
func (s *shipped) declared(one *held) map[string]candidate {
	out := map[string]candidate{}
	found := func(line int, why string) candidate {
		return candidate{pkg: one.rel, file: one.file, why: why, line: line}
	}

	for _, name := range one.build.names {
		out[name] = found(one.build.line, one.build.why)
	}

	for _, each := range one.build.uses {
		if each.name != "" && s.mayDeclare(each.module, one.rel) {
			out[each.name] = found(one.build.line, one.build.why)
		}
	}

	for _, lib := range one.build.calls {
		if lib.rule == libraryRule {
			out[lib.text(attrName)] = found(lib.line, lib.flaw)
		}
	}

	return out
}

func isTest(rel string) bool { return under(rel, "test", "tests", "testdata") }

func under(rel string, folders ...string) bool {
	return slices.ContainsFunc(strings.Split(rel, "/"), func(part string) bool {
		return slices.Contains(folders, part)
	})
}

// isSample matches the folders that rtly takes to hold samples.
func isSample(rel string) bool {
	return isTest(rel) || under(rel, "example", "examples", "research", "notes", "bench")
}

func (s *shipped) macro(file, rel string) error {
	if filepath.Ext(file) != ".bzl" {
		return nil
	}

	raw, err := os.ReadFile(file) //nolint:gosec // the package folder
	if err != nil {
		return fmt.Errorf("read %s: %w", rel, err)
	}

	if mayDeclare(string(raw)) {
		s.macros = append(s.macros, rel)
	}

	if s.files == nil {
		s.files = map[string]bzl{}
	}

	s.files[rel] = readModule(string(raw))

	return nil
}

func obeyed(rel string, entry fs.DirEntry) bool {
	switch rel {
	case ".bazelversion",
		".bazeliskrc",
		".bazelignore",
		"tools/bazel",
		"tools/build_rules/prelude_bazel":
		return true
	default:
		return entry.Type()&fs.ModeSymlink != 0 || entry.Name() == "PROJECT.scl"
	}
}

type folder struct {
	libraries map[string]call
	binaries  map[string]bool
	aliases   map[string]string
	file      string
	tests     []call
}

type node struct {
	rests    []string
	deps     []label
	open     bool
	unproved bool
}

// maxAliases is how many aliases one label may lead through.
const maxAliases = 8

type closure struct {
	folders map[string]folder
	// broken keeps why a folder cannot be loaded, so that it is read once.
	broken map[string]error
	// tied gives, by folder, its tests by the library that each one's crate leads to.
	tied        map[string]map[label][]call
	nodes       map[label]node
	claims      map[label]bool
	seen        map[label]bool
	seenForeign foreignCache
	doubted     map[label]bool
	outside     map[string]string
	stated      map[string]bool
	laid        layout
	processors  *processors
	root        string
	standard    bool
	// loose says that the claimed library is not proved, so its dependencies need not be.
	loose bool
}

func newClosure(root string, claimed map[label]bool, opts ...Options) *closure {
	outside, stated := declaredDeps(root, opts)

	return &closure{
		root:        root,
		folders:     map[string]folder{},
		broken:      map[string]error{},
		tied:        map[string]map[label][]call{},
		nodes:       map[label]node{},
		claims:      claimed,
		seen:        map[label]bool{},
		seenForeign: newForeignCache(),
		doubted:     map[label]bool{},
		outside:     outside,
		stated:      stated,
		standard:    false,
		loose:       false,
		laid:        globOrList,
		processors:  newProcessors(root),
	}
}

func (c *closure) plan(want label) (Plan, error) {
	clear(c.seen)

	pkg, err := c.claimed(want)
	if err != nil {
		return Plan{}, err
	}

	return Plan{
		Library:    pkg.library,
		Package:    want.pkg,
		Tests:      pkg.tests,
		Properties: nil,
		Unproved:   pkg.open,
		Axioms:     pkg.axioms,
		dir:        filepath.Join(c.root, filepath.FromSlash(want.pkg)),
		pkg:        pkg,
		own:        nil,
		uncovered:  "",
		Unchecked:  nil,
	}, nil
}

func (c *closure) claimed(want label) (target, error) {
	lib, err := c.library(want)
	if err != nil {
		return target{}, err
	}

	if len(lib.list(attrAxioms)) > 0 && !unprovedLibrary(&lib) {
		return target{}, refuse("the library %s sets axioms", want.name)
	}

	pkg := target{
		library:  want.name,
		tests:    nil,
		proved:   !unprovedLibrary(&lib),
		unproved: slices.Concat([]string{}, lib.list(attrUnproved), lib.list(attrOpenTests)),
		open:     lib.list(attrUnproved),
		axioms:   []string{},
		foreign:  false,
		root:     rootFile(&lib),
		features: lib.list(attrFeatures),
		unlisted: nil,
	}

	if tooLong(pkg.unproved) {
		return target{}, refuse("%s names an unproved module too long to be one", want.name)
	}

	err = testsOf(&pkg, &lib, want, c.folders[want.pkg].file, c.testsFor(want))
	if err != nil {
		return target{}, err
	}

	err = plainModules(filepath.Join(c.root, filepath.FromSlash(want.pkg)), pkg.root)
	if err != nil {
		return target{}, err
	}

	c.seen[want] = true
	c.loose = !pkg.proved

	return pkg, c.deps(&lib, want.pkg)
}

// testsFor gives the tests of the folder of a library whose crate leads to it.
func (c *closure) testsFor(want label) []call {
	tied, known := c.tied[want.pkg]
	if !known {
		tied = map[label][]call{}
		tests := c.folders[want.pkg].tests

		for idx := range tests {
			if crate, ok := crateOf(&tests[idx], want.pkg); ok {
				end := c.actual(crate)
				tied[end] = append(tied[end], tests[idx])
			}
		}

		c.tied[want.pkg] = tied
	}

	return tied[want]
}

// crateOf reads the crate of a test.
func crateOf(test *call, pkg string) (label, bool) {
	return parseLabel(mainRepo(test.text(wordCrate)), pkg)
}

// testsOf names the tests of a library, and refuses a setting that could change what it proves. A
// test whose crate only an alias or a newer reading leads to the library is left out instead.
func testsOf(pkg *target, lib *call, want label, file string, tests []call) error {
	for _, test := range tests {
		fault, why := unlistable(&test, lib, want.name)

		switch {
		case why == nil:
			pkg.tests = append(pkg.tests, test.text(attrName))
		case plainCrate(&test, want):
			return why
		default:
			pkg.unlisted = append(pkg.unlisted, fmt.Sprintf(
				"%s line %d: the rattle_test %s is not listed as a test: %s",
				quoted(file, quotedPath), test.line, quoted(test.text(attrName), quotedName), fault,
			))
		}
	}

	return nil
}

// plainCrate tells a crate that names the library in so many words.
func plainCrate(test *call, want label) bool {
	named, ok := parseLabel(test.text(wordCrate), want.pkg)

	return ok && named == want && !test.args[wordCrate].respelt
}

// unlistable says why a test cannot be listed, and the refusal that this is for a plain crate.
func unlistable(test, lib *call, name string) (string, error) {
	if test.flaw != "" {
		return test.flaw, refuse("a test of %s, line %d: %s", name, test.line, test.flaw)
	}

	if !targetName.MatchString(test.text(attrName)) {
		return "it has no plain name", refuse("a test of %s has no plain name", name)
	}

	for _, key := range slices.Sorted(maps.Keys(test.args)) {
		if !harmlessOnTest(test, key) && !repeats(test, lib, key) {
			return fmt.Sprintf("it sets %.40s", key),
				refuse("a test of %s, line %d, sets %.40s", name, test.line, key)
		}
	}

	return "", nil
}

// harmlessOnTest tells a setting of a test that leaves alone what the library's proofs cover.
func harmlessOnTest(test *call, key string) bool {
	switch key {
	case attrName, wordCrate, "size", "timeout", attrProcessor:
		return true
	case attrLarge, "flaky", attrConstEval:
		return test.args[key].kind == kindBool
	case attrTestOnly, attrTags, attrForeign:
		return unaffecting(key, test.args[key])
	default:
		return false
	}
}

// same tells that a test gives the value its library gives.
func same(set value, lib *call, key string) bool {
	return set.kind == lib.args[key].kind && set.str == lib.text(key) &&
		slices.Equal(set.list, lib.list(key))
}

// repeats tells a setting of a test that leaves its library's proofs as they are.
func repeats(test, lib *call, key string) bool {
	set := test.args[key]

	switch key {
	case attrProved:
		// The library is built and proved as a target of its own, whatever a test of it sets.
		return set.kind == kindBool && (set.str == pyFalse || !unprovedLibrary(lib))
	case attrAxioms:
		return unprovedLibrary(lib) && same(set, lib, key)
	case attrEnv, attrLogic, attrFeatures:
		return same(set, lib, key)
	default:
		return false
	}
}

func (c *closure) deps(lib *call, from string) error {
	for _, dep := range slices.Concat(lib.list(attrDeps), lib.list(attrTestDeps)) {
		_, declared := c.declared(dep)
		if declared || strings.HasPrefix(dep, rattlePrefix) {
			continue
		}

		next, ok := parseLabel(dep, from)
		if !ok {
			return refuse("it depends on %s, which is outside the archive", quoted(dep, quotedPath))
		}

		next = c.provenDep(next)
		if c.seen[next] || c.claims[next] {
			continue
		}

		c.seen[next] = true

		err := c.dependency(next)
		if err != nil {
			return err
		}
	}

	return nil
}

// provenDep is actual, except that a proved claim follows no alias to what rests on an unproved
// library, so that it is left out alone and the other libraries are still claimed.
func (c *closure) provenDep(want label) label {
	end := c.actual(want)
	if end == want || c.loose {
		return end
	}

	rests, known := c.doubted[end]
	if !known {
		rests = c.restsOnUnproved(end)
		c.doubted[end] = rests
	}

	if rests {
		return want
	}

	return end
}

func (c *closure) restsOnUnproved(start label) bool {
	seen := map[label]bool{start: true}

	for todo := []label{start}; len(todo) > 0; {
		last := todo[len(todo)-1]
		todo = todo[:len(todo)-1]

		lib, err := c.library(last)
		if err != nil {
			continue
		}

		if unprovedLibrary(&lib) {
			return true
		}

		for _, dep := range slices.Concat(lib.list(attrDeps), lib.list(attrTestDeps)) {
			next, ok := parseLabel(dep, last.pkg)
			if !ok {
				continue
			}

			next = c.actual(next)
			if !seen[next] {
				seen[next] = true
				todo = append(todo, next)
			}
		}
	}

	return false
}

// actual follows the aliases of the archive to the library that a label stands for. A label it
// cannot follow comes back as it is, and is then refused.
func (c *closure) actual(want label) label {
	for step, followed := want, 0; followed <= maxAliases; followed++ {
		if c.isLibrary(step) {
			return step
		}

		next, ok := c.aliasOf(step)
		if !ok {
			break
		}

		step = next
	}

	return want
}

// silent tells a crate, seen from the package from, that needs no warning: it leads to a
// rattle_binary, or into a BUILD file of another folder that cannot be read.
func (c *closure) silent(crate label, from string) bool {
	for followed := 0; followed <= maxAliases; followed++ {
		loaded, err := c.load(crate.pkg)
		if err != nil {
			_, missing := rawBuild(filepath.Join(c.root, filepath.FromSlash(crate.pkg)))

			return crate.pkg != from && missing == nil
		}

		if loaded.binaries[crate.name] {
			return true
		}

		next, found := loaded.aliases[crate.name]
		if !found {
			break
		}

		crate, found = parseLabel(mainRepo(next), crate.pkg)
		if !found {
			break
		}
	}

	return false
}

func (c *closure) isLibrary(want label) bool {
	loaded, err := c.load(want.pkg)
	if err != nil {
		return false
	}

	_, ok := loaded.libraries[want.name]

	return ok
}

func (c *closure) aliasOf(want label) (label, bool) {
	loaded, err := c.load(want.pkg)
	if err != nil {
		return want, false
	}

	actual, ok := loaded.aliases[want.name]
	if !ok {
		return want, false
	}

	return parseLabel(actual, want.pkg)
}

func (c *closure) dependency(want label) error {
	lib, err := c.library(want)
	if err != nil {
		return err
	}

	if !c.loose && unprovedLibrary(&lib) {
		return refuse(
			"its dependency %s sets proved = False, and a proved library cannot depend on one",
			want.name,
		)
	}

	err = assumesNothing(&lib, want.name)
	if err != nil {
		return err
	}

	return c.deps(&lib, want.pkg)
}

func tooLong(names []string) bool {
	return slices.ContainsFunc(names, func(name string) bool { return len(name) > maxName })
}

// openBelow names the claimed libraries under want whose unproved modules its proofs rely on.
func (c *closure) openBelow(want label) []string {
	return c.below(want, func(lib node) bool { return lib.open })
}

func (c *closure) below(want label, picked func(node) bool) []string {
	out := []string{}

	for _, next := range c.reached(want) {
		if next != want && picked(c.node(next)) {
			out = append(out, next.name)
		}
	}

	slices.Sort(out)

	return out
}

// reached lists want and every own library under it.
func (c *closure) reached(want label) []label {
	seen, queue := map[label]bool{want: true}, []label{want}

	for at := 0; at < len(queue); at++ {
		for _, below := range c.node(queue[at]).deps {
			if !seen[below] {
				seen[below] = true
				queue = append(queue, below)
			}
		}
	}

	return queue
}

// node reads a library's dependencies once, each named once.
func (c *closure) node(want label) node {
	if known, ok := c.nodes[want]; ok {
		return known
	}

	lib := c.folders[want.pkg].libraries[want.name]
	out := node{
		deps:     nil,
		rests:    nil,
		open:     len(lib.list(attrUnproved)) > 0,
		unproved: unprovedLibrary(&lib),
	}
	listed := map[label]bool{}

	for _, dep := range slices.Concat(lib.list(attrDeps), lib.list(attrTestDeps)) {
		if found, declared := c.declared(dep); declared {
			out.rests = append(out.rests, found)
		}

		below, ok := parseLabel(dep, want.pkg)
		if ok {
			below = c.actual(below)
		}

		if ok && !listed[below] {
			listed[below] = true
			out.deps = append(out.deps, below)
		}
	}

	c.nodes[want] = out

	return out
}

func unprovedLibrary(lib *call) bool {
	proved := lib.args[attrProved]

	return proved.kind == kindBool && proved.str == pyFalse
}

func assumesNothing(lib *call, name string) error {
	for _, key := range []string{attrUnproved, attrOpenTests, attrAxioms} {
		if len(lib.list(key)) > 0 && (key != attrAxioms || !unprovedLibrary(lib)) {
			return refuse("its dependency %s sets %s", name, key)
		}
	}

	return nil
}

func (c *closure) library(want label) (call, error) {
	loaded, err := c.load(want.pkg)
	if err != nil {
		return call{}, err
	}

	lib, ok := loaded.libraries[want.name]
	if !ok {
		return call{}, refuse("there is no rattle_library //%.100s:%.60s", want.pkg, want.name)
	}

	if c.standard && want.name == coreLibrary {
		delete(lib.args, attrUsesCore)
	}

	if lib.flaw != "" {
		return call{}, refuse("%s line %d: %s", quoted(loaded.file, quotedPath), lib.line, lib.flaw)
	}

	err = c.strict(filepath.Join(c.root, filepath.FromSlash(want.pkg)), &lib, want.name)

	return lib, err
}

func (c *closure) strict(dir string, lib *call, name string) error {
	// The standard libraries keep the shorter list: their rules let a library do more.
	allowed := []string{
		attrName, attrDeps, attrSeen, attrTestDeps, "crate_edition", attrConstEval,
		attrProved, attrUnproved, attrOpenTests, attrAxioms,
		attrSliced, attrLarge, attrDepth, attrUsesCore, attrLogic,
	}

	key := ""

	if c.standard {
		for _, given := range slices.Sorted(maps.Keys(lib.args)) {
			if !slices.Contains(allowed, given) {
				key = given
			}
		}
	} else {
		key = untaken(dir, lib, c.laid, c.processors)
	}

	if key != "" {
		return refuse(
			"the rattle_library %s sets %.40s, which the hub does not take: remove it",
			name, key,
		)
	}

	proved, set := lib.args[attrProved]
	if set && proved.kind != kindBool {
		return refuse("%s sets proved to other than True or False", name)
	}

	return buildSettings(lib, name)
}

func buildSettings(lib *call, name string) error {
	for _, key := range []string{attrSliced, attrLarge} {
		flag, given := lib.args[key]
		if given && flag.kind != kindBool {
			return refuse("the rattle_library %s sets %s to other than True or False", name, key)
		}
	}

	return proofSettings(lib, name)
}

func proofSettings(lib *call, name string) error {
	// Rattle knows core by its crate name, so without the real one any crate so named stands in.
	core, given := lib.args[attrUsesCore]
	if given && (core.kind != kindBool || core.str != pyTrue) {
		return refuse("the rattle_library %s does not use the real core", name)
	}

	logic, given := lib.args[attrLogic]
	if given && (logic.kind != kindString || logic.str != frontLogic) {
		return refuse(
			"the rattle_library %s sets logic to other than %s, the one the hub takes",
			name, quoted(frontLogic, quotedPath),
		)
	}

	depth, set := lib.args[attrDepth]
	if set && !shallow(depth) {
		return refuse("%s is proved only above the default max_type_depth", name)
	}

	return nil
}

// A theorem holds for its max_type_depth and every larger one, so none above the default is taken.
func shallow(depth value) bool {
	number, err := strconv.Atoi(depth.str)

	return depth.kind == kindInt && err == nil && number <= defaultDepth
}

func (c *closure) load(pkg string) (folder, error) {
	if loaded, ok := c.folders[pkg]; ok {
		return loaded, nil
	}

	if err, failed := c.broken[pkg]; failed {
		return folder{}, err
	}

	loaded, err := c.read(pkg)
	if err != nil {
		c.broken[pkg] = err

		return folder{}, err
	}

	c.folders[pkg] = loaded

	return loaded, nil
}

func (c *closure) read(pkg string) (folder, error) {
	dir := filepath.Join(c.root, filepath.FromSlash(pkg))

	found, err := rawBuild(dir)
	if err != nil {
		return folder{}, refuse("//%.100s has no BUILD file", pkg)
	}

	file := path.Join(pkg, found.name)

	calls, aliases, err := c.parse(dir, found.text)
	if err != nil {
		return folder{}, refuse("%s: %v", quoted(file, quotedPath), err)
	}

	err = noSubpackages(dir)
	if err != nil {
		return folder{}, err
	}

	loaded := index(calls)
	loaded.file, loaded.aliases = file, targets(aliases)

	return loaded, nil
}

// targets gives the actual of each alias name, the first that is a plain string.
func targets(aliases []alias) map[string]string {
	out := map[string]string{}

	for _, one := range aliases {
		if _, has := out[one.name]; !has && one.read {
			out[one.name] = one.actual
		}
	}

	return out
}

func (c *closure) parse(dir, raw string) ([]call, []alias, error) {
	if !c.standard {
		build := parseBuild(dir, raw)
		if build.why != "" {
			return nil, nil, fmt.Errorf("line %d: %w: %s", build.line, errSyntax, build.why)
		}

		return build.calls, build.aliases, nil
	}

	calls, err := parseStandard(raw)

	return withCore(calls), nil, err
}

// libraryNames gives the names of the libraries and of the binaries that a BUILD file declares,
// and whether those are surely all of them.
func libraryNames(build string) (hook.Declared, bool) {
	var out hook.Declared

	read := parseBuild("", build)
	sure := read.why == "" && read.hidden == 0

	for _, one := range read.calls {
		if one.rule != libraryRule && one.rule != binaryRule {
			continue
		}

		sure = sure && one.flaw == "" && one.text(attrName) != ""

		switch {
		case one.text(attrName) == "":
		case one.rule == libraryRule:
			out.Libraries = append(out.Libraries, one.text(attrName))
		default:
			out.Binaries = append(out.Binaries, one.text(attrName))
		}
	}

	return out, sure
}

func index(calls []call) folder {
	out := folder{
		libraries: map[string]call{}, binaries: map[string]bool{},
		tests: nil, file: "", aliases: nil,
	}

	for _, one := range calls {
		switch one.rule {
		case libraryRule:
			if _, twice := out.libraries[one.text(attrName)]; !twice {
				out.libraries[one.text(attrName)] = one
			}
		case testRule:
			out.tests = append(out.tests, one)
		case binaryRule:
			out.binaries[one.text(attrName)] = true
		default:
		}
	}

	return out
}

func noSubpackages(dir string) error {
	for _, folder := range []string{srcDir, attrSpecs, lemmasDir, attrProofs} {
		err := filepath.WalkDir(
			filepath.Join(dir, folder),
			func(_ string, entry fs.DirEntry, err error) error {
				if errors.Is(err, fs.ErrNotExist) {
					return nil
				}

				if err != nil {
					return err
				}

				if !entry.IsDir() && slices.Contains(buildNames(), entry.Name()) {
					return refuse(
						"a BUILD file under %s/ would leave files out of the proof",
						folder,
					)
				}

				return nil
			},
		)
		if err != nil {
			return fmt.Errorf("read %s: %w", folder, err)
		}
	}

	return nil
}

func parseLabel(text, from string) (label, bool) {
	out := label{pkg: from, name: strings.TrimPrefix(text, ":")}

	if rest, ok := strings.CutPrefix(text, "//"); ok {
		pkg, name, named := strings.Cut(rest, ":")
		if !named {
			name = path.Base(pkg)
		}

		if pkg != "" && !packagePath.MatchString(pkg) {
			return label{pkg: "", name: ""}, false
		}

		out = label{pkg: pkg, name: name}
	}

	return out, targetName.MatchString(out.name)
}

type buildText struct{ name, text string }

func rawBuild(dir string) (buildText, error) {
	for _, name := range buildNames() {
		raw, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // the package folder
		if err == nil {
			return buildText{name: name, text: string(raw)}, nil
		}
	}

	return buildText{name: "", text: ""}, fmt.Errorf("%w: no BUILD.bazel in %s", ErrBad, dir)
}

func buildNames() []string { return []string{"BUILD.bazel", "BUILD"} }
