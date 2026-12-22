package claims

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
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
	attrSources  = "srcs"
	attrRoot     = "root"
	attrSpecs    = "specs"
	attrProofs   = "proofs"
	globbed      = "glob"

	attrSliced   = "sliced"
	attrLarge    = "large"
	attrDepth    = "needs_type_depth"
	attrUsesCore = "uses_core"
	attrLogic    = "logic"
	defaultDepth = 128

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
func Locate(root, library string) (Plan, error) {
	found, err := scan(root)
	if err != nil {
		return Plan{}, err
	}

	want, err := only(found, library)
	if err != nil {
		return Plan{}, err
	}

	plan, err := newClosure(root, map[label]bool{want: true}).plan(want)
	if err != nil {
		return Plan{}, err
	}

	if !plan.pkg.proved {
		return Plan{}, refuse("%s sets proved = False, so building it proves nothing", library)
	}

	plan.Properties = properties(plan.dir, &plan.pkg)

	return plan, nil
}

func only(found map[string][]string, library string) (label, error) {
	folders := found[library]
	if len(folders) != 1 {
		return label{}, refuse(
			"%d packages hold a rattle_library named %.60q",
			len(folders),
			library,
		)
	}

	if folders[0] != "" && !packagePath.MatchString(folders[0]) {
		return label{}, refuse("the library is in a folder Bazel cannot name")
	}

	return label{pkg: folders[0], name: library}, nil
}

func scan(root string) (map[string][]string, error) {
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
			return refuse("Bazel would obey the file %.100q", rel)
		}

		if entry.IsDir() {
			walk.visit(file, rel)

			return nil
		}

		if walk.inModule(rel) {
			return nil
		}

		return macro(file, rel)
	})
	if err != nil {
		return nil, fmt.Errorf("look for the library: %w", err)
	}

	return walk.claimable()
}

type held struct {
	err    error
	rel    string
	names  []string
	sample bool
}

type shipped struct {
	modules []string
	held    []held
	// main tells that a library outside the sample folders exists, so theirs are not claimed.
	main bool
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

	if s.inModule(rel) {
		return
	}

	names, err := holds(dir)
	if names == nil && err == nil {
		return
	}

	sample := isSample(rel)
	s.main = s.main || !sample && IsBazel(dir)
	s.held = append(s.held, held{err: err, rel: rel, names: names, sample: sample})
}

func (s *shipped) claimable() (map[string][]string, error) {
	found := map[string][]string{}

	for _, one := range s.held {
		if one.sample && s.main {
			continue
		}

		if one.err != nil && isTest(one.rel) && s.readable() {
			continue
		}

		if one.err != nil {
			return nil, fmt.Errorf("look for the library: %w", one.err)
		}

		for _, name := range one.names {
			found[name] = append(found[name], one.rel)
		}
	}

	return found, nil
}

func (s *shipped) readable() bool {
	return slices.ContainsFunc(s.held, func(one held) bool { return len(one.names) > 0 })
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

// holds refuses a BUILD file that names the rule in a form that may hide which libraries it has.
func holds(dir string) ([]string, error) {
	raw, err := rawBuild(dir)
	if err != nil || !strings.Contains(raw, libraryRule) && !escapedLoad.MatchString(raw) {
		return nil, nil //nolint:nilerr // a folder with no BUILD file holds no library
	}

	calls, err := parseBuild(raw)
	if err != nil {
		return nil, refuse("a BUILD file names %s: %v", libraryRule, err)
	}

	names := []string{}

	for _, lib := range calls {
		if lib.rule == libraryRule {
			names = append(names, lib.text(attrName))
		}
	}

	slices.Sort(names)

	return slices.Compact(names), nil
}

func macro(file, rel string) error {
	if filepath.Ext(file) != ".bzl" {
		return nil
	}

	raw, err := os.ReadFile(file) //nolint:gosec // the package folder
	if err != nil {
		return fmt.Errorf("read %s: %w", rel, err)
	}

	if strings.Contains(string(raw), libraryRule) || escapedLoad.Match(raw) {
		return refuse("%.100q can declare a %s that no BUILD file shows", rel, libraryRule)
	}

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
	tests     map[label][]call
}

type node struct {
	deps     []label
	open     bool
	unproved bool
}

type closure struct {
	folders  map[string]folder
	nodes    map[label]node
	claims   map[label]bool
	seen     map[label]bool
	root     string
	standard bool
	// loose says that the claimed library is not proved, so its dependencies need not be.
	loose bool
}

func newClosure(root string, claimed map[label]bool) *closure {
	return &closure{
		root:     root,
		folders:  map[string]folder{},
		nodes:    map[label]node{},
		claims:   claimed,
		seen:     map[label]bool{},
		standard: false,
		loose:    false,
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
		Unproved:   pkg.unproved,
		Axioms:     pkg.axioms,
		dir:        filepath.Join(c.root, filepath.FromSlash(want.pkg)),
		pkg:        pkg,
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
	}

	if tooLong(pkg.unproved) {
		return target{}, refuse("%s names an unproved module too long to be one", want.name)
	}

	pkg.tests, err = c.tests(want, &lib)
	if err != nil {
		return target{}, err
	}

	err = plainModules(filepath.Join(c.root, filepath.FromSlash(want.pkg)))
	if err != nil {
		return target{}, err
	}

	c.seen[want] = true
	c.loose = !pkg.proved

	return pkg, c.deps(&lib, want.pkg)
}

func (c *closure) tests(want label, lib *call) ([]string, error) {
	var out []string

	for _, test := range c.folders[want.pkg].tests[want] {
		if !targetName.MatchString(test.text(attrName)) {
			return nil, refuse("a test of %s has no plain name", want.name)
		}

		for key := range test.args {
			if !slices.Contains([]string{attrName, "crate", "size", "timeout"}, key) &&
				!repeats(&test, lib, key) {
				return nil, refuse("a test of %s sets %.40s", want.name, key)
			}
		}

		out = append(out, test.text(attrName))
	}

	return out, nil
}

func repeats(test, lib *call, key string) bool {
	set := test.args[key]

	switch key {
	case attrProved:
		return set.kind == kindBool && (set.str == pyFalse) == unprovedLibrary(lib)
	case attrLogic:
		return set.kind == kindString && lib.args[key].kind == kindString &&
			set.str == lib.args[key].str
	default:
		return false
	}
}

func (c *closure) deps(lib *call, from string) error {
	for _, dep := range slices.Concat(lib.list(attrDeps), lib.list(attrTestDeps)) {
		if strings.HasPrefix(dep, rattlePrefix) {
			continue
		}

		next, ok := parseLabel(dep, from)
		if !ok {
			return refuse("it depends on %.100q, which is outside the archive", dep)
		}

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
	seen, queue, out := map[label]bool{want: true}, []label{want}, []string{}

	for len(queue) > 0 {
		next := queue[0]
		queue = queue[1:]
		lib := c.node(next)

		if next != want && picked(lib) {
			out = append(out, next.name)
		}

		for _, below := range lib.deps {
			if !seen[below] {
				seen[below] = true
				queue = append(queue, below)
			}
		}
	}

	slices.Sort(out)

	return out
}

// node reads a library's dependencies once, each named once.
func (c *closure) node(want label) node {
	if known, ok := c.nodes[want]; ok {
		return known
	}

	lib := c.folders[want.pkg].libraries[want.name]
	out := node{deps: nil, open: len(lib.list(attrUnproved)) > 0, unproved: unprovedLibrary(&lib)}
	listed := map[label]bool{}

	for _, dep := range slices.Concat(lib.list(attrDeps), lib.list(attrTestDeps)) {
		below, ok := parseLabel(dep, want.pkg)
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

	err = strict(&lib, want.name)

	return lib, err
}

func strict(lib *call, name string) error {
	allowed := []string{
		attrName, attrDeps, "visibility", attrTestDeps, "crate_edition", "const_eval",
		attrProved, attrUnproved, attrOpenTests, attrAxioms,
		attrSliced, attrLarge, attrDepth, attrUsesCore, attrLogic,
	}

	for key := range lib.args {
		if !slices.Contains(allowed, key) {
			return refuse(
				"the rattle_library %s sets %.40s, which the hub does not take: remove it",
				name, key,
			)
		}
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
			"the rattle_library %s sets logic to other than %q, the one the hub takes",
			name, frontLogic,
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

	dir := filepath.Join(c.root, filepath.FromSlash(pkg))

	raw, err := rawBuild(dir)
	if err != nil {
		return folder{}, refuse("//%.100s has no BUILD file", pkg)
	}

	calls, err := c.parse(raw)
	if err != nil {
		return folder{}, refuse("//%.100s: %v", pkg, err)
	}

	err = noSubpackages(dir)
	if err != nil {
		return folder{}, err
	}

	c.folders[pkg] = index(calls, pkg)

	return c.folders[pkg], nil
}

func (c *closure) parse(raw string) ([]call, error) {
	if !c.standard {
		return parseBuild(raw)
	}

	calls, err := parseStandard(raw)

	return withCore(calls), err
}

func index(calls []call, pkg string) folder {
	out := folder{libraries: map[string]call{}, tests: map[label][]call{}}

	for _, one := range calls {
		switch one.rule {
		case libraryRule:
			if _, twice := out.libraries[one.text(attrName)]; !twice {
				out.libraries[one.text(attrName)] = one
			}
		case testRule:
			if crate, ok := parseLabel(one.text("crate"), pkg); ok {
				out.tests[crate] = append(out.tests[crate], one)
			}
		default:
		}
	}

	return out
}

func noSubpackages(dir string) error {
	for _, folder := range []string{"src", attrSpecs, "lemmas", attrProofs} {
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

func rawBuild(dir string) (string, error) {
	for _, name := range buildNames() {
		raw, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // the package folder
		if err == nil {
			return string(raw), nil
		}
	}

	return "", fmt.Errorf("%w: no BUILD.bazel in %s", ErrBad, dir)
}

func buildNames() []string { return []string{"BUILD.bazel", "BUILD"} }
