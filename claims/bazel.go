package claims

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	memorySafe    = "memory safe, no undefined behaviour"
	versionPrefix = "rattle sha256:"
	versionDigits = 16
)

var (
	comment     = regexp.MustCompile(`(?m)#.*$`)
	libraryCall = regexp.MustCompile(`(?:^|[^\w.])rattle_library\(`)
	override    = regexp.MustCompile(`\blocal_path_override\s*\(`)
)

type target struct {
	library string
	// root is the lib file under src that the library names, if it names one.
	root     string
	tests    []string
	unproved []string
	// open leaves out unproved_tests, which only the test build has. Only open is published.
	open     []string
	axioms   []string
	features []string
	// unlisted warns of each test that is left out of tests.
	unlisted []string
	proved   bool
	// foreign gives memory safety the scope ForeignScope.
	foreign bool
}

func IsBazel(dir string) bool {
	text, err := readBuild(dir)

	return err == nil && libraryCall.MatchString(text)
}

type Plan struct {
	Library string
	Package string
	Tests   []string

	Properties []Property

	Unproved []string
	Axioms   []string

	// Unchecked names the dependencies that were not looked into for ForeignScope.
	Unchecked []string

	dir string
	// own is OwnName by the name in Properties.
	own       plainNames
	uncovered string
	pkg       target
}

func Bazel(dir string) (Plan, error) {
	found, err := rawBuild(dir)
	if err != nil {
		return Plan{}, err
	}

	pkg, err := parseTarget(dir, found.text)
	if err != nil {
		return Plan{}, err
	}

	err = plainModules(dir, pkg.root)
	if err != nil {
		return Plan{}, err
	}

	cache := newForeignCache()

	foreign, err := cache.look(dir, dependencyPatterns(dir, found.text))
	if err != nil {
		return Plan{}, fmt.Errorf("%w: %w", ErrBad, err)
	}

	pkg.foreign = foreign.found
	props, own := properties(dir, &pkg)

	return Plan{
		Library:    pkg.library,
		Package:    "",
		Tests:      pkg.tests,
		Properties: props,
		Unproved:   pkg.open,
		Axioms:     pkg.axioms,
		dir:        dir,
		pkg:        pkg,
		own:        own,
		uncovered:  "",
		Unchecked:  below(dir, foreign.unchecked),
	}, nil
}

func (plan *Plan) Claims(root, hash string) ([]byte, error) {
	rel, err := filepath.Rel(root, plan.dir)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBad, err)
	}

	listed := filepath.Join(
		root,
		"bazel-bin",
		filepath.FromSlash(rel),
		plan.Library+".verdict.axioms",
	)

	props, _ := properties(plan.dir, &plan.pkg)

	return plan.encode(hash, props, countAxioms(listed))
}

// Unbuilt gives the claims of a source that no build has proved: every property is assumed.
func (plan *Plan) Unbuilt(hash string) ([]byte, error) {
	props, _ := properties(plan.dir, &plan.pkg)

	return plan.encode(hash, assume(props), 0)
}

func assume(props []Property) []Property {
	for idx := range props {
		props[idx].Status = statusAssumed
	}

	return props
}

func (plan *Plan) encode(hash string, props []Property, listed int) ([]byte, error) {
	return encodePlan(hash, props, plan.pkg.open, max(len(plan.pkg.axioms), listed))
}

func encodePlan(hash string, props []Property, unproved []string, axioms int) ([]byte, error) {
	return encode(&Claims{
		Rattlec:         versionPrefix + strings.TrimPrefix(hash, "sha256:")[:versionDigits],
		CompilerHash:    hash,
		Properties:      props,
		UnprovedModules: unproved,
		Axioms:          axioms,
		Holes:           0,
		ContractShare:   0,
	})
}

func isMemorySafe(prop *Property) bool {
	return prop.Name == memorySafe || prop.Name == prop.Covers+"::"+memorySafe
}

func properties(dir string, pkg *target) ([]Property, plainNames) {
	found := unqualified(dir, pkg)
	if pkg.foreign && pkg.proved {
		noteForeign(&found.props[0])
	}

	return qualify(found.props, found.modules, found.again)
}

func unqualified(dir string, pkg *target) *collection {
	safe := Property{
		Name:      memorySafe,
		Status:    statusProved,
		Says:      "",
		Scope:     "",
		Covers:    pkg.library,
		Statement: "",
	}

	if len(pkg.open) > 0 {
		safe.Status = statusAssumed
	}

	found := sourced(dir, pkg)
	found.props = append([]Property{safe}, found.props...)
	found.modules = append(moduleNames{pkg.library}, found.modules...)

	for idx := range found.again {
		found.again[idx]++
	}

	return found
}

func readBuild(dir string) (string, error) {
	for _, name := range []string{"BUILD.bazel", "BUILD"} {
		raw, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // the package folder
		if err == nil {
			return comment.ReplaceAllString(string(raw), ""), nil
		}
	}

	return "", fmt.Errorf("%w: no BUILD.bazel in %s", ErrBad, dir)
}

// splitCalls sorts the calls of a BUILD file into its libraries and the names of its tests.
func splitCalls(calls []call) ([]call, []string, error) {
	var libs []call

	var tests []string

	for _, one := range calls {
		if one.flaw != "" {
			return nil, nil, fmt.Errorf("%w: BUILD line %d: %s", ErrBad, one.line, one.flaw)
		}

		switch one.rule {
		case libraryRule:
			libs = append(libs, one)
		case testRule:
			tests = append(tests, one.text(attrName))
		default:
		}
	}

	return libs, tests, nil
}

func parseTarget(dir, text string) (target, error) {
	build := parseBuild(dir, text)
	if build.why != "" {
		return target{}, fmt.Errorf("%w: BUILD line %d: %s", ErrBad, build.line, build.why)
	}

	libs, tests, err := splitCalls(build.calls)
	if err != nil {
		return target{}, err
	}

	if len(libs) != 1 {
		return target{}, fmt.Errorf("%w: expected one rattle_library, found %d", ErrBad, len(libs))
	}

	return targetOf(dir, &libs[0], tests, globOrList, newProcessors(dir))
}

// Libraries names the rattle_library targets of the folder at dir, when each reads well alone.
// A library that sets proved = False is never claimed, so its settings are not judged.
func Libraries(dir string) ([]string, error) {
	found, err := rawBuild(dir)
	if err != nil {
		return nil, err
	}

	build := parseBuild(dir, found.text)
	if build.why != "" {
		return nil, fmt.Errorf("%w: BUILD line %d: %s", ErrBad, build.line, build.why)
	}

	libs, tests, err := splitCalls(build.calls)
	if err != nil {
		return nil, err
	}

	names, err := named(dir, libs, tests)
	if err != nil {
		return nil, err
	}

	cache := newForeignCache()

	_, err = cache.look(dir, dependencyPatterns(dir, found.text))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBad, err)
	}

	return names, nil
}

func named(dir string, libs []call, tests []string) ([]string, error) {
	names, taken := make([]string, 0, len(libs)), map[string]bool{}
	// A file may declare any number of libraries, so what they share is read once.
	laid, processor, roots := listedOnce(), newProcessors(dir), map[string]bool{}

	for idx := range libs {
		lib := &libs[idx]
		name := lib.text(attrName)

		if len(libs) > 1 && (!targetName.MatchString(name) || taken[name]) {
			return nil, fmt.Errorf("%w: a rattle_library has no plain name of its own", ErrBad)
		}

		names, taken[name] = append(names, name), true

		if unprovedLibrary(lib) {
			continue
		}

		pkg, failed := targetOf(dir, lib, tests, laid, processor)
		if failed != nil {
			return nil, failed
		}

		if roots[pkg.root] {
			continue
		}

		failed = plainModules(dir, pkg.root)
		if failed != nil {
			return nil, failed
		}

		roots[pkg.root] = true
	}

	if len(roots) == 0 {
		return nil, fmt.Errorf("%w: no rattle_library here sets proved = True", ErrBuild)
	}

	return names, nil
}

func targetOf(
	dir string, lib *call, tests []string, laid layout, processor *processors,
) (target, error) {
	pkg := target{
		library:  lib.text(attrName),
		tests:    tests,
		proved:   true,
		unproved: slices.Concat([]string{}, lib.list(attrUnproved), lib.list(attrOpenTests)),
		open:     lib.list(attrUnproved),
		axioms:   slices.Concat([]string{}, lib.list(attrAxioms)),
		foreign:  false,
		root:     rootFile(lib),
		features: lib.list(attrFeatures),
		unlisted: nil,
	}

	if pkg.library == "" {
		return target{}, fmt.Errorf("%w: the rattle_library has no name", ErrBad)
	}

	if tooLong(pkg.unproved) {
		return target{}, fmt.Errorf("%w: an unproved module has too long a name", ErrBad)
	}

	err := provedTrue(lib)
	if err != nil {
		return target{}, err
	}

	return pkg, harmless(dir, lib, laid, processor)
}

// harmless refuses an attribute that could change what the rules prove, and any unknown one.
func harmless(dir string, lib *call, laid layout, processor *processors) error {
	if key := untaken(dir, lib, laid, processor); key != "" {
		return fmt.Errorf(
			"%w: the rattle_library sets %.40s, which the hub does not take: remove it",
			ErrBad, key,
		)
	}

	err := buildSettings(lib, lib.text(attrName))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBad, err)
	}

	return nil
}

// untaken names an attribute of a library that could change what is proved, if it has one.
func untaken(dir string, lib *call, laid layout, processor *processors) string {
	unchanging := []string{
		attrName, attrDeps, attrSeen, attrTestDeps, "crate_edition", attrConstEval,
		attrProved, attrUnproved, attrOpenTests, attrAxioms,
		attrSources, attrSliced, attrLarge, attrDepth, attrUsesCore, attrLogic,
		"proof_megabytes", "threads", "fuel", attrTestOnly, attrTags, attrEnv, attrForeign,
		attrFeatures, attrOnBuild,
	}
	usual := map[string][]string{
		attrSpecs:  {"specs/**/*.antt", "lemmas/**/*.antt"},
		attrProofs: {"proofs/**/*.antt"},
	}

	for _, key := range slices.Sorted(maps.Keys(lib.args)) {
		got := lib.args[key]
		if key == attrRoot && libRoot(dir, got) || key == attrProcessor && processor.taken(got) {
			continue
		}

		patterns, known := usual[key]
		if known && laid(dir, patterns, got) {
			continue
		}

		if !slices.Contains(unchanging, key) || !unaffecting(key, got) {
			return key
		}
	}

	return ""
}

// layout tells whether a value names just the files that Rattle looks for itself.
type layout func(dir string, patterns []string, got value) bool

func usualGlob(_ string, patterns []string, got value) bool {
	return got.str == globbed && slices.Equal(got.list, patterns)
}

func globOrList(dir string, patterns []string, got value) bool {
	return listedOnce()(dir, patterns, got)
}

// listedOnce is globOrList for many libraries, which lists the folders of the patterns once.
func listedOnce() layout {
	listed := map[string][]string{}

	return func(dir string, patterns []string, got value) bool {
		if got.kind != kindList || got.str != "" {
			return usualGlob(dir, patterns, got)
		}

		key := dir + "\x00" + strings.Join(patterns, "\x00")

		matched, known := listed[key]
		if !known {
			for _, pattern := range patterns {
				folder, _, _ := strings.Cut(pattern, "/")
				for _, rel := range listFiles(filepath.Join(dir, folder), ".antt") {
					matched = append(matched, folder+"/"+rel)
				}
			}

			slices.Sort(matched)
			listed[key] = matched
		}

		return len(got.list) == len(matched) &&
			slices.Equal(slices.Sorted(slices.Values(got.list)), matched)
	}
}

// unaffecting tells whether a value leaves alone what is built and where the build runs.
func unaffecting(key string, got value) bool {
	kinds := map[string]kind{
		attrSources: kindList, attrTestOnly: kindBool, attrEnv: kindDict,
		attrTags: kindList, attrForeign: kindList, attrFeatures: kindList,
	}
	if want, known := kinds[key]; known && got.kind != want {
		return false
	}

	switch key {
	case attrOnBuild:
		return got.kind == kindBool && got.str == pyTrue
	case attrSources:
		return got.str == globbed || !slices.ContainsFunc(got.list, elsewhere)
	case attrTags:
		return !slices.ContainsFunc(got.list, unconfined)
	case attrForeign:
		return len(got.list) == 0
	default:
		return true
	}
}

// elsewhere tells a source that is not a file of this package which no rule may make.
func elsewhere(file string) bool {
	return strings.ContainsAny(file, ":@") || strings.HasPrefix(file, "/") || !shadows(file)
}

// unconfined tells a tag that lets an action reach past its sandbox.
func unconfined(tag string) bool {
	return tag == "local" || tag == "no-sandbox" ||
		strings.HasPrefix(tag, "requires-") || strings.HasPrefix(tag, "supports-")
}

func rootFile(lib *call) string { return strings.TrimPrefix(lib.text(attrRoot), "src/") }

// libRoot tells a root that names one of the two lib files of a package.
func libRoot(dir string, root value) bool {
	if root.kind != kindString || root.str != "src/lib.rt" && root.str != "src/lib.rs" {
		return false
	}

	info, err := os.Stat(filepath.Join(dir, filepath.FromSlash(root.str)))

	return err == nil && info.Mode().IsRegular()
}

func provedTrue(lib *call) error {
	proved, set := lib.args[attrProved]
	if set && (proved.kind != kindBool || proved.str != pyTrue) {
		return fmt.Errorf(
			"%w: proved is not True, so building it proves nothing: set proved = True",
			ErrBuild,
		)
	}

	return nil
}

func Workspace(dir string) (string, error) {
	for cur := dir; ; cur = filepath.Dir(cur) {
		_, err := os.Stat(filepath.Join(cur, "MODULE.bazel"))
		if err == nil {
			return cur, nil
		}

		if filepath.Dir(cur) == cur {
			return "", fmt.Errorf("%w: no MODULE.bazel above %s", ErrBad, dir)
		}
	}
}

func CompilerHash(root string) (string, error) {
	module := filepath.Join(root, "MODULE.bazel")

	raw, err := os.ReadFile(module) //nolint:gosec // the workspace file
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrBad, err)
	}

	path, err := rattlePath(comment.ReplaceAllString(string(raw), ""))
	if err != nil {
		return "", err
	}

	folder := filepath.FromSlash(path)
	if !filepath.IsAbs(folder) {
		folder = filepath.Join(root, folder)
	}

	binary, err := os.ReadFile( //nolint:gosec // the toolchain the workspace names
		filepath.Join(folder, "build", "rattle"),
	)
	if err != nil {
		return "", fmt.Errorf("hash rattle: %w", err)
	}

	sum := sha256.Sum256(binary)

	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func rattlePath(text string) (string, error) {
	var paths []string

	for _, loc := range override.FindAllStringIndex(text, -1) {
		args, err := (&lexer{text: text, at: loc[1], standard: false}).args()
		if err != nil {
			return "", fmt.Errorf("%w: local_path_override takes other than plain values", ErrBad)
		}

		if args["module_name"].str == rattleModule && args["path"].kind == kindString {
			paths = append(paths, args["path"].str)
		}
	}

	if len(paths) != 1 {
		return "", fmt.Errorf(
			"%w: MODULE.bazel has %d local_path_override lines for rattle and needs one: add "+
				`local_path_override(module_name = "rattle", path = "<your Rattle folder>")`,
			ErrBad, len(paths),
		)
	}

	return paths[0], nil
}

func countAxioms(path string) int {
	return len(axiomLines(path))
}

func axiomLines(path string) []string {
	raw, err := os.ReadFile(path) //nolint:gosec // a build output
	if err != nil {
		return nil
	}

	var lines []string

	for line := range strings.Lines(string(raw)) {
		if strings.HasPrefix(line, "axiom ") {
			lines = append(lines, strings.TrimSpace(line))
		}
	}

	return lines
}
