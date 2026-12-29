package claims

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/rattlery/core/archive"
	"github.com/rattlery/core/manifest"
)

// ForeignScope marks memory safety that rests on imported foreign functions.
const ForeignScope = "assumes foreign code"

const literal = `\s*(?:"([^"\\]*)"|r#*"([^"]*)"#*)`

var (
	externWord  = regexp.MustCompile(`\bextern\b`)
	noImport    = regexp.MustCompile(`^extern(?:\s+(?:crate|fn)\b|\s*\{\s*\})`)
	macroOpen   = regexp.MustCompile(`[\pL\pM\pN_]\s*!\s*(?:[\pL\pM\pN_#]+\s*)?[({\[]`)
	includeUse  = regexp.MustCompile(`\binclude\b\s*(?:!\s*[^=\s]|as\b)`)
	includeFile = regexp.MustCompile(`^include\s*!\s*[({\[]` + literal + `\s*,?\s*[)}\]]`)
	attrOpen    = regexp.MustCompile(`#\s*!?\s*\[`)
	pathAttr    = regexp.MustCompile(`^\s*(?:r#)?(?:path\s*=|cfg_attr\b)`)
	pathKey     = regexp.MustCompile(`\bpath\s*=`)
	pathValue   = regexp.MustCompile(`^` + literal)
)

// WithoutForeign gives a scope as it was before ForeignScope, which older claims lack.
func WithoutForeign(scope string) string {
	return also(slices.DeleteFunc(strings.Split(scope, "; "), func(part string) bool {
		return part == ForeignScope
	})...)
}

type looked struct {
	unchecked []string
	found     bool
}

type dependency struct {
	below   []string
	foreign bool
}

const byteOrderMark = 0xFEFF

func noteForeign(safe *Property) { safe.Scope = also(safe.Scope, ForeignScope) }

// foreignCache holds what was read, so that each file and each dependency is read once.
type foreignCache struct {
	files map[string][]string
	read  map[string]sourceRead
	deps  map[string]dependencyRead
}

func newForeignCache() foreignCache {
	return foreignCache{
		files: map[string][]string{}, read: map[string]sourceRead{},
		deps: map[string]dependencyRead{},
	}
}

type sourceRead struct {
	// named are the files that include! and #[path] bring in.
	named    map[string]bool
	literals map[string]bool
	unnamed  bool
	foreign  bool
}

type dependencyRead struct {
	err error
	dep dependency
}

// below gives the paths of files from the folder root.
func below(root string, files []string) []string {
	out := make([]string, 0, len(files))
	for _, file := range files {
		out = append(
			out,
			filepath.ToSlash(
				strings.TrimPrefix(file, filepath.Clean(root)+string(filepath.Separator)),
			),
		)
	}

	return out
}

// foreign tells whether want or a library under it imports foreign code. When none is seen to, it
// also names what it did not look into: the dependencies whose sources it could not read, and the
// sources that bring in code outside srcs.
func (c *closure) foreign(want label, sources map[string]string) (looked, error) {
	var beyond []string

	for _, lib := range c.reached(want) {
		rule := c.folders[lib.pkg].libraries[lib.name]
		patterns := rule.list(attrSources)

		if len(patterns) == 0 {
			patterns = []string{"src/**"}
		}

		got, err := c.seenForeign.look(filepath.Join(c.root, filepath.FromSlash(lib.pkg)), patterns)
		if err != nil {
			return looked{}, refuse("look for foreign code: %v", err)
		}

		if got.found {
			return looked{found: true, unchecked: nil}, nil
		}

		beyond = append(beyond, below(c.root, got.unchecked)...)
	}

	out := c.foreignDeps(c.restsOn(want), sources)
	if !out.found {
		out.unchecked = append(out.unchecked, beyond...)
		slices.Sort(out.unchecked)
		out.unchecked = slices.Compact(out.unchecked)
	}

	return out, nil
}

func (c *closure) foreignDeps(deps []string, sources map[string]string) looked {
	var unchecked []string

	seen := map[string]bool{}

	for next := 0; next < len(deps); next++ {
		name, _, _ := strings.Cut(deps[next], " ")
		if seen[name] {
			continue
		}

		seen[name] = true

		dep, known := c.seenForeign.deps[name]
		if !known {
			dep.dep, dep.err = c.seenForeign.dependencyForeign(sources[name])
			c.seenForeign.deps[name] = dep
		}

		if dep.dep.foreign {
			return looked{found: true, unchecked: nil}
		}

		if dep.err != nil {
			unchecked = append(unchecked, deps[next])
		}

		deps = append(deps, dep.dep.below...)
	}

	return looked{found: false, unchecked: unchecked}
}

func (f *foreignCache) dependencyForeign(root string) (dependency, error) {
	none := dependency{foreign: false, below: nil}
	if root == "" {
		return none, fs.ErrNotExist
	}

	below, err := listedBy(root)
	if err != nil {
		return none, err
	}

	found, err := f.foreignPackages(root)

	return dependency{foreign: found, below: below}, err
}

func listedBy(root string) ([]string, error) {
	raw, err := os.ReadFile(filepath.Join(root, archive.ManifestName)) //nolint:gosec // the package
	if err != nil {
		return nil, fmt.Errorf("read the manifest: %w", err)
	}

	man, code := manifest.Parse(raw)
	if code != "" {
		return nil, fmt.Errorf("%w: the manifest of a dependency: %s", ErrBad, string(code))
	}

	below := make([]string, 0, len(man.Deps))
	for _, dep := range man.Deps {
		below = append(below, dep.Name+" "+dep.Version)
	}

	return below, nil
}

func (f *foreignCache) foreignPackages(root string) (bool, error) {
	var unread error

	found, built := false, false

	err := filepath.WalkDir(root, func(dir string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.IsDir() {
			return err
		}

		build, noBuild := rawBuild(dir)
		if noBuild != nil {
			return nil //nolint:nilerr // only a Bazel package has sources that are built
		}

		built = true

		found, err = linksForeign(dir, build.text)
		if err != nil {
			unread = err
		}

		if !found {
			var got looked

			got, err = f.look(dir, dependencyPatterns(dir, build.text))
			found = got.found

			if len(got.unchecked) > 0 {
				unread = fmt.Errorf("%w: a dependency brings in code outside srcs", ErrBad)
			}
		}

		if found {
			return fs.SkipAll
		}

		return err
	})
	if err != nil {
		return false, fmt.Errorf("look for foreign code: %w", err)
	}

	return verdict(found, built, unread)
}

// verdict gives foreign code that was seen, or else why a dependency was not fully read.
func verdict(found, built bool, unread error) (bool, error) {
	switch {
	case found:
		return true, nil
	case !built:
		return false, fmt.Errorf("%w: a dependency has no BUILD file", ErrBad)
	default:
		return false, unread
	}
}

func dependencyPatterns(dir, text string) []string {
	calls := parseBuild(dir, text).calls
	out := make([]string, 0, len(calls)+1)
	out = append(out, "src/**")

	for _, one := range calls {
		out = append(out, one.list(attrSources)...)
	}

	return out
}

// linksForeign tells whether a rule of a BUILD file links code that is not Rattle.
func linksForeign(dir, text string) (bool, error) {
	build := parseBuild(dir, text)

	for _, one := range build.calls {
		for _, key := range []string{attrForeign, attrRustForeign} {
			got, set := one.args[key]
			if set && (got.kind != kindList || len(got.list) > 0) {
				return true, nil
			}
		}
	}

	if build.why != "" {
		return false, fmt.Errorf(
			"%w: BUILD line %d of a dependency: %s",
			ErrBad,
			build.line,
			build.why,
		)
	}

	if slices.ContainsFunc(build.calls, build.unreadSources) {
		return false, fmt.Errorf("%w: a dependency has sources that cannot be read", ErrBad)
	}

	return false, nil
}

// unreadSources tells a call that may build what its srcs do not show. No dependent builds a test.
func (p *parsed) unreadSources(one call) bool {
	return one.rule != testRule && (one.flaw != "" || p.mayNameTargets(one.args[attrSources]))
}

// mayNameTargets tells srcs that Bazel may resolve to a target instead of a source file.
func (p *parsed) mayNameTargets(got value) bool {
	switch got.str {
	case globbed:
		return false
	case starred:
		return true
	default:
		return slices.ContainsFunc(got.list, p.mayNameTarget)
	}
}

func (p *parsed) mayNameTarget(src string) bool {
	if strings.ContainsAny(src, ":@") || strings.HasPrefix(src, "/") {
		return true
	}

	ext := path.Ext(src)
	if ext == extRt || ext == extRust || strings.Contains(src, "*") {
		return false
	}

	info, err := os.Stat(filepath.Join(p.dir, filepath.FromSlash(src)))

	return err != nil || !info.Mode().IsRegular()
}

// look reads the Rattle and Rust files of the folder dir that the patterns of srcs name. unchecked
// are those of them that bring in a file which is not one of these.
func (f *foreignCache) look(dir string, patterns []string) (looked, error) {
	all, known := f.files[dir]
	if !known {
		all = listFiles(dir, ".rt", ".rs")
		f.files[dir] = all
	}

	wanted := globs(patterns)
	named := map[string]bool{}

	var files []string

	for _, rel := range all {
		if wanted.MatchString(rel) {
			file := filepath.Join(dir, filepath.FromSlash(rel))
			files, named[file] = append(files, file), true
		}
	}

	var unchecked []string

	for _, file := range files {
		got, err := f.readForeign(file)
		if err != nil {
			return looked{}, err
		}

		if got.foreign {
			return looked{found: true, unchecked: nil}, nil
		}

		missing := func(other string) bool { return !named[other] }
		if got.unnamed || slices.ContainsFunc(slices.Collect(maps.Keys(got.named)), missing) {
			unchecked = append(unchecked, file)
		}
	}

	return looked{found: false, unchecked: unchecked}, nil
}

// globs matches what any of the patterns of a Bazel glob matches.
func globs(patterns []string) *regexp.Regexp {
	all := make([]string, len(patterns))

	for idx, pattern := range patterns {
		parts := strings.Split(path.Clean(pattern), "/")
		for step, part := range parts {
			switch {
			case part == "**" && step == len(parts)-1:
				parts[step] = ".*"
			case part == "**":
				parts[step] = "(?:[^/]*/)*"
			default:
				parts[step] = strings.ReplaceAll(regexp.QuoteMeta(part), `\*`, "[^/]*")
				if step < len(parts)-1 {
					parts[step] += "/"
				}
			}
		}

		all[idx] = strings.Join(parts, "")
	}

	out, err := regexp.Compile("^(?:" + strings.Join(all, "|") + ")$")
	if err != nil {
		return regexp.MustCompile("")
	}

	return out
}

func (f *foreignCache) readForeign(file string) (sourceRead, error) {
	if got, known := f.read[file]; known {
		return got, nil
	}

	raw, err := os.ReadFile(file) //nolint:gosec // inside an unpacked package
	if err != nil {
		return sourceRead{}, fmt.Errorf("read the sources: %w", err)
	}

	out := sourceRead{
		named:    map[string]bool{},
		literals: map[string]bool{},
		unnamed:  false,
		foreign:  false,
	}

	text := withoutPreamble(file, strings.TrimPrefix(string(raw), string(rune(byteOrderMark))))
	out.scan(file, text)

	if below := belowShebang(text); below != text {
		out.scan(file, below)
	}

	f.read[file] = out

	return out, nil
}

// The compiler skips a shebang line, whose quote would hide what follows.
func belowShebang(source string) string {
	if !strings.HasPrefix(source, "#!") {
		return source
	}

	_, rest, _ := strings.Cut(source, "\n")

	return rest
}

func (r *sourceRead) scan(file, text string) {
	code := rustBare(text)
	brackets := []byte(code)
	r.foreign = r.foreign || declaresForeign(code)

	if strings.Contains(code, "include") {
		for _, loc := range includeUse.FindAllStringIndex(code, -1) {
			r.bring(file, includeFile.FindStringSubmatch(text[loc[0]:]))
		}
	}

	if strings.Contains(code, "path") {
		r.scanPaths(file, text, code, brackets)
	}
}

func (r *sourceRead) scanPaths(file, text, code string, brackets []byte) {
	depth, seen := 0, 0

	for next := 0; ; {
		loc := attrOpen.FindStringIndex(code[next:])
		if loc == nil {
			return
		}

		start, body := next+loc[0], next+loc[1]
		depth += strings.Count(code[seen:start], "{") - strings.Count(code[seen:start], "}")
		seen = start
		next = groupEnd(brackets, body-1)

		for _, key := range pathKeys(code[body:next]) {
			// Inside a block the path starts from the folder of an inline module.
			if depth > 0 {
				r.unnamed = true
			} else {
				r.bring(file, pathValue.FindStringSubmatch(text[body+key[1]:]))
			}
		}
	}
}

// pathKeys gives where an attribute sets a path, itself or under cfg_attr.
func pathKeys(attr string) [][]int {
	head := pathAttr.FindStringIndex(attr)

	switch {
	case head == nil:
		return nil
	case attr[head[1]-1] == '=':
		return [][]int{head}
	default:
		return pathKey.FindAllStringIndex(attr, -1)
	}
}

// bring notes the file that a literal names, or that it cannot be told.
func (r *sourceRead) bring(from string, found []string) {
	literal := strings.Join(found[min(1, len(found)):], "")
	if len(found) == 0 || strings.HasPrefix(literal, "/") {
		r.unnamed = true

		return
	}

	if _, known := r.literals[literal]; !known {
		r.literals[literal] = true
		r.named[filepath.Join(filepath.Dir(from), filepath.FromSlash(literal))] = true
	}
}

// A macro can build a block from pieces, so there the word extern is enough.
func declaresForeign(code string) bool {
	if !strings.Contains(code, "extern") {
		return false
	}

	for _, loc := range externWord.FindAllStringIndex(code, -1) {
		if !noImport.MatchString(code[loc[0]:]) {
			return true
		}
	}

	text := []byte(code)

	for next := 0; ; {
		loc := macroOpen.FindIndex(text[next:])
		if loc == nil {
			return false
		}

		open := next + loc[1] - 1
		next = groupEnd(text, open)

		if externWord.Match(text[open:next]) {
			return true
		}
	}
}
