package claims

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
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
	comment  = regexp.MustCompile(`(?m)#.*$`)
	override = regexp.MustCompile(`\blocal_path_override\s*\(`)
)

type target struct {
	library  string
	tests    []string
	unproved []string
	axioms   []string
	proved   bool
}

func IsBazel(dir string) bool {
	text, err := readBuild(dir)

	return err == nil && len(callBodies(text, "rattle_library")) > 0
}

type Plan struct {
	Library string
	Package string
	Tests   []string

	Properties []Property

	Unproved []string
	Axioms   []string

	dir string
	pkg target
}

func Bazel(dir string) (Plan, error) {
	text, err := rawBuild(dir)
	if err != nil {
		return Plan{}, err
	}

	pkg, err := parseTarget(dir, text)
	if err != nil {
		return Plan{}, err
	}

	return Plan{
		Library:    pkg.library,
		Package:    "",
		Tests:      pkg.tests,
		Properties: properties(dir, &pkg),
		Unproved:   pkg.unproved,
		Axioms:     pkg.axioms,
		dir:        dir,
		pkg:        pkg,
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

	return plan.encode(hash, properties(plan.dir, &plan.pkg), countAxioms(listed))
}

// Unbuilt gives the claims of a source that no build has proved: every property is assumed.
func (plan *Plan) Unbuilt(hash string) ([]byte, error) {
	props := properties(plan.dir, &plan.pkg)
	for idx := range props {
		props[idx].Status = statusAssumed
	}

	return plan.encode(hash, props, 0)
}

func (plan *Plan) encode(hash string, props []Property, listed int) ([]byte, error) {
	return encode(&Claims{
		Rattlec:         versionPrefix + strings.TrimPrefix(hash, "sha256:")[:versionDigits],
		CompilerHash:    hash,
		Properties:      props,
		UnprovedModules: plan.pkg.unproved,
		Axioms:          max(len(plan.pkg.axioms), listed),
		Holes:           0,
		ContractShare:   0,
	})
}

func properties(dir string, pkg *target) []Property {
	safe := Property{
		Name:      memorySafe,
		Status:    statusProved,
		Says:      "",
		Scope:     "",
		Covers:    pkg.library,
		Statement: "",
	}

	return append([]Property{safe}, SourceProperties(dir, pkg.library, pkg.axioms, pkg.unproved)...)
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

func parseTarget(dir, text string) (target, error) {
	calls, err := parseBuild(text)
	if err != nil {
		return target{}, fmt.Errorf("%w: %w", ErrBad, err)
	}

	var libs []call

	var tests []string

	for _, one := range calls {
		switch one.rule {
		case libraryRule:
			libs = append(libs, one)
		case testRule:
			tests = append(tests, one.text(attrName))
		default:
		}
	}

	if len(libs) != 1 {
		return target{}, fmt.Errorf("%w: expected one rattle_library, found %d", ErrBad, len(libs))
	}

	lib := libs[0]
	pkg := target{
		library:  lib.text(attrName),
		tests:    tests,
		proved:   true,
		unproved: slices.Concat([]string{}, lib.list(attrUnproved), lib.list(attrOpenTests)),
		axioms:   slices.Concat([]string{}, lib.list(attrAxioms)),
	}

	if pkg.library == "" {
		return target{}, fmt.Errorf("%w: the rattle_library has no name", ErrBad)
	}

	err = provedTrue(&lib)
	if err != nil {
		return target{}, err
	}

	return pkg, harmless(dir, &lib)
}

// harmless refuses an attribute that could change what the rules prove, and any unknown one.
func harmless(dir string, lib *call) error {
	unchanging := []string{
		attrName, attrDeps, "visibility", attrTestDeps, "crate_edition", "const_eval",
		attrProved, attrUnproved, attrOpenTests, attrAxioms,
		attrSources, "large", "proof_megabytes", "threads", "fuel",
	}
	layout := map[string][]string{
		attrSpecs:  {"specs/**/*.antt", "lemmas/**/*.antt"},
		attrProofs: {"proofs/**/*.antt"},
	}

	for key, got := range lib.args {
		if key == attrRoot && defaultRoot(dir, got) {
			continue
		}

		patterns, laid := layout[key]
		if laid && got.str == globbed && slices.Equal(got.list, patterns) {
			continue
		}

		if !slices.Contains(unchanging, key) {
			return fmt.Errorf("%w: the rattle_library sets %.40s", ErrBad, key)
		}
	}

	return nil
}

func defaultRoot(dir string, root value) bool {
	for stem, other := range map[string]string{"src/lib.rt": "src/lib.rs", "src/lib.rs": "src/lib.rt"} {
		_, err := os.Stat(filepath.Join(dir, filepath.FromSlash(other)))
		if root.kind == kindString && root.str == stem && errors.Is(err, fs.ErrNotExist) {
			return true
		}
	}

	return false
}

func provedTrue(lib *call) error {
	proved, set := lib.args[attrProved]
	if set && (proved.kind != kindBool || proved.str != pyTrue) {
		return fmt.Errorf("%w: proved is not True, so building it proves nothing", ErrBuild)
	}

	return nil
}

func callBodies(text, name string) []string {
	var bodies []string

	opener := regexp.MustCompile(`(?:^|[^\w.])` + name + `\(`)

	for _, loc := range opener.FindAllStringIndex(text, -1) {
		end := closing(text, loc[1])
		if end >= 0 {
			bodies = append(bodies, text[loc[1]:end])
		}
	}

	return bodies
}

func closing(text string, start int) int {
	depth, quote := 1, byte(0)

	for idx := start; idx < len(text); idx++ {
		char := text[idx]

		if quote != 0 {
			if char == quote {
				quote = 0
			}

			continue
		}

		if char == '"' || char == '\'' {
			quote = char

			continue
		}

		depth += nesting(char)
		if depth == 0 {
			return idx
		}
	}

	return -1
}

func nesting(char byte) int {
	switch char {
	case '(':
		return 1
	case ')':
		return -1
	default:
		return 0
	}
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

	binary, err := os.ReadFile( //nolint:gosec // the toolchain the workspace names
		filepath.Join(root, filepath.FromSlash(path), "build", "rattle"),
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
		args, err := (&lexer{text: text, at: loc[1]}).args()
		if err != nil {
			return "", fmt.Errorf("%w: local_path_override takes other than plain values", ErrBad)
		}

		if args["module_name"].str == "rattle" && args["path"].kind == kindString {
			paths = append(paths, args["path"].str)
		}
	}

	if len(paths) != 1 {
		return "", fmt.Errorf("%w: MODULE.bazel needs one local_path_override for rattle", ErrBad)
	}

	return paths[0], nil
}

func countAxioms(path string) int {
	raw, err := os.ReadFile(path) //nolint:gosec // a build output
	if err != nil {
		return 0
	}

	count := 0

	for line := range strings.Lines(string(raw)) {
		if strings.HasPrefix(line, "axiom ") {
			count++
		}
	}

	return count
}
