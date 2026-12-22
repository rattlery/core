package claims

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	memorySafe    = "memory safe, no undefined behaviour"
	versionPrefix = "rattle sha256:"
	versionDigits = 16
)

var (
	comment    = regexp.MustCompile(`(?m)#.*$`)
	quoted     = regexp.MustCompile(`"([^"]*)"`)
	provedAttr = regexp.MustCompile(`\bproved\s*=\s*(\w+)`)
	pathAttr   = regexp.MustCompile(`\bpath\s*=\s*"([^"]*)"`)
)

type target struct {
	library  string
	tests    []string
	unproved []string
	// open leaves out unproved_tests, which only the test build has.
	open   []string
	axioms []string
	proved bool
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
	text, err := readBuild(dir)
	if err != nil {
		return Plan{}, err
	}

	pkg, err := parseTarget(text)
	if err != nil {
		return Plan{}, err
	}

	err = plainModules(dir)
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
	return plan.encode(hash, assume(properties(plan.dir, &plan.pkg)), 0)
}

func assume(props []Property) []Property {
	for idx := range props {
		props[idx].Status = statusAssumed
	}

	return props
}

func (plan *Plan) encode(hash string, props []Property, listed int) ([]byte, error) {
	return encodePlan(hash, props, plan.pkg.unproved, max(len(plan.pkg.axioms), listed))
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

func properties(dir string, pkg *target) []Property {
	return qualify(unqualified(dir, pkg))
}

func unqualified(dir string, pkg *target) ([]Property, moduleNames) {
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

	found, from := sourced(dir, pkg)

	return append([]Property{safe}, found...), append([]string{pkg.library}, from...)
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

func parseTarget(text string) (target, error) {
	libs := callBodies(text, "rattle_library")
	if len(libs) != 1 {
		return target{}, fmt.Errorf("%w: expected one rattle_library, found %d", ErrBad, len(libs))
	}

	pkg := target{
		library:  stringAttr(libs[0], "name"),
		tests:    nil,
		proved:   true,
		unproved: append(listAttr(libs[0], attrUnproved), listAttr(libs[0], attrOpenTests)...),
		open:     listAttr(libs[0], attrUnproved),
		axioms:   listAttr(libs[0], "axioms"),
	}

	if pkg.library == "" {
		return target{}, fmt.Errorf("%w: the rattle_library has no name", ErrBad)
	}

	if tooLong(pkg.unproved) {
		return target{}, fmt.Errorf("%w: an unproved module has too long a name", ErrBad)
	}

	match := provedAttr.FindStringSubmatch(libs[0])
	if len(match) > 0 && match[1] != pyTrue {
		return target{}, fmt.Errorf(
			"%w: proved is not True, so building it proves nothing",
			ErrBuild,
		)
	}

	for _, body := range callBodies(text, "rattle_test") {
		pkg.tests = append(pkg.tests, stringAttr(body, "name"))
	}

	return pkg, nil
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

func stringAttr(body, key string) string {
	match := regexp.MustCompile(`\b` + key + `\s*=\s*"([^"]*)"`).FindStringSubmatch(body)
	if match == nil {
		return ""
	}

	return match[1]
}

func listAttr(body, key string) []string {
	match := regexp.MustCompile(`\b` + key + `\s*=\s*\[([^\]]*)\]`).FindStringSubmatch(body)
	if match == nil {
		return []string{}
	}

	items := []string{}
	for _, item := range quoted.FindAllStringSubmatch(match[1], -1) {
		items = append(items, item[1])
	}

	return items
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

	for _, body := range callBodies(comment.ReplaceAllString(string(raw), ""), "local_path_override") {
		match := pathAttr.FindStringSubmatch(body)
		if match == nil || stringAttr(body, "module_name") != "rattle" {
			continue
		}

		binary, readErr := os.ReadFile( //nolint:gosec // the toolchain the workspace names
			filepath.Join(root, filepath.FromSlash(match[1]), "build", "rattle"),
		)
		if readErr != nil {
			return "", fmt.Errorf("hash rattle: %w", readErr)
		}

		sum := sha256.Sum256(binary)

		return "sha256:" + hex.EncodeToString(sum[:]), nil
	}

	return "", fmt.Errorf("%w: MODULE.bazel has no local_path_override for rattle", ErrBad)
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
