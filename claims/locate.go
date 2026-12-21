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
)

var ErrRefused = errors.New("the package could not be checked")

var (
	targetName  = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	packagePath = regexp.MustCompile(
		`^[A-Za-z0-9_+-][A-Za-z0-9_.+-]*(/[A-Za-z0-9_+-][A-Za-z0-9_.+-]*)*$`,
	)
)

type label struct {
	pkg  string
	name string
}

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, args...))
}

// Library is the library that the memory safety claim covers.
func Library(props []Property) (string, error) {
	for _, prop := range props {
		if prop.Name == memorySafe && targetName.MatchString(prop.Covers) {
			return prop.Covers, nil
		}
	}

	return "", refuse("the claims name no library")
}

// Locate plans the build of one library in the Bazel workspace at root, and refuses
// whatever could make that build pass without the Rattle rules proving the library.
func Locate(root, library string) (Plan, error) {
	found, err := scan(root, library)
	if err != nil {
		return Plan{}, err
	}

	if len(found) != 1 {
		return Plan{}, refuse("%d packages hold a rattle_library named %.60q", len(found), library)
	}

	if found[0] != "" && !packagePath.MatchString(found[0]) {
		return Plan{}, refuse("the library is in a folder Bazel cannot name")
	}

	walk := &closure{root: root, calls: map[string][]call{}, seen: map[label]bool{}}

	pkg, err := walk.claimed(label{pkg: found[0], name: library})
	if err != nil {
		return Plan{}, err
	}

	dir := filepath.Join(root, filepath.FromSlash(found[0]))
	props := properties(dir, &pkg)
	names := make([]string, 0, len(props))

	for _, prop := range props {
		names = append(names, prop.Name)
	}

	return Plan{
		Library:  pkg.library,
		Package:  found[0],
		Tests:    pkg.tests,
		Names:    names,
		Unproved: pkg.unproved,
		Axioms:   pkg.axioms,
		dir:      dir,
		pkg:      pkg,
	}, nil
}

func scan(root, library string) ([]string, error) {
	var found []string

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

		if entry.IsDir() && holds(file, library) {
			if rel == "." {
				rel = ""
			}

			found = append(found, rel)
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("look for the library: %w", err)
	}

	return found, nil
}

func holds(dir, library string) bool {
	text, err := readBuild(dir)
	if err != nil {
		return false
	}

	return slices.ContainsFunc(callBodies(text, libraryRule), func(body string) bool {
		return stringAttr(body, attrName) == library
	})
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

type closure struct {
	calls map[string][]call
	seen  map[label]bool
	root  string
}

func (c *closure) claimed(want label) (target, error) {
	lib, err := c.library(want)
	if err != nil {
		return target{}, err
	}

	pkg := target{
		library: want.name,
		tests:   nil,
		proved:  true,
		unproved: append(
			append([]string{}, lib.list("unproved")...),
			lib.list("unproved_tests")...),
		axioms: append([]string{}, lib.list("axioms")...),
	}

	for _, test := range c.calls[want.pkg] {
		crate, ok := parseLabel(test.text("crate"), want.pkg)
		if test.rule != testRule || !ok || crate != want {
			continue
		}

		if !targetName.MatchString(test.text(attrName)) {
			return target{}, refuse("a test of %s has no plain name", want.name)
		}

		pkg.tests = append(pkg.tests, test.text(attrName))
	}

	c.seen[want] = true

	return pkg, c.deps(&lib, want.pkg)
}

func (c *closure) deps(lib *call, from string) error {
	for _, dep := range slices.Concat(lib.list("deps"), lib.list("test_deps")) {
		if strings.HasPrefix(dep, rattlePrefix) {
			continue
		}

		next, ok := parseLabel(dep, from)
		if !ok {
			return refuse("it depends on %.100q, which is outside the archive", dep)
		}

		if c.seen[next] {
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

	for _, key := range []string{"unproved", "unproved_tests", "axioms"} {
		if len(lib.list(key)) > 0 {
			return refuse("its dependency %s sets %s", want.name, key)
		}
	}

	return c.deps(&lib, want.pkg)
}

func (c *closure) library(want label) (call, error) {
	calls, err := c.load(want.pkg)
	if err != nil {
		return call{}, err
	}

	for _, lib := range calls {
		if lib.rule != libraryRule || lib.text(attrName) != want.name {
			continue
		}

		err = strict(&lib, want.name)

		return lib, err
	}

	return call{}, refuse("there is no rattle_library //%.100s:%.60s", want.pkg, want.name)
}

func strict(lib *call, name string) error {
	allowed := []string{
		attrName, "deps", "visibility", "test_deps", "crate_edition", "const_eval",
		attrProved, "unproved", "unproved_tests", "axioms",
	}

	for key := range lib.args {
		if !slices.Contains(allowed, key) {
			return refuse("the rattle_library %s sets %.40s", name, key)
		}
	}

	proved, set := lib.args[attrProved]
	if set && (proved.kind != kindBool || proved.str != pyTrue) {
		return refuse("%s is not proved, so building it proves nothing", name)
	}

	return nil
}

func (c *closure) load(pkg string) ([]call, error) {
	if calls, ok := c.calls[pkg]; ok {
		return calls, nil
	}

	dir := filepath.Join(c.root, filepath.FromSlash(pkg))

	raw, err := rawBuild(dir)
	if err != nil {
		return nil, refuse("//%.100s has no BUILD file", pkg)
	}

	calls, err := parseBuild(raw)
	if err != nil {
		return nil, refuse("//%.100s: %v", pkg, err)
	}

	err = noSubpackages(dir)
	if err != nil {
		return nil, err
	}

	c.calls[pkg] = calls

	return calls, nil
}

func noSubpackages(dir string) error {
	for _, folder := range []string{"src", "specs", "lemmas", "proofs"} {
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
