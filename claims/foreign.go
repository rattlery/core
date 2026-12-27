package claims

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/rattlery/core/archive"
	"github.com/rattlery/core/manifest"
)

// ForeignScope marks memory safety that rests on imported foreign functions.
const ForeignScope = "assumes foreign code"

var (
	foreignLexeme = regexp.MustCompile(`//[^\n]*|/\*|[bc]?r#*"|"(?:[^"\\]|\\(?s:.))*"|` +
		`'(?:\\.[^\n']*|[^\\'\n])'|'?[\pL\pM\pN_]+`)
	commentMark = regexp.MustCompile(`/\*|\*/`)
	externWord  = regexp.MustCompile(`\bextern\b`)
	noImport    = regexp.MustCompile(`^extern\s+(?:crate|fn)\b|^extern\s*\{\s*\}`)
	macroOpen   = regexp.MustCompile(`[\pL\pM\pN_]\s*!\s*(?:[\pL\pM\pN_#]+\s*)?[({\[]`)
	pathWord    = regexp.MustCompile(`\bpath\b`)
	quotedPiece = regexp.MustCompile(`"([^"\\\n]+)"`)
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

func noteForeign(safe *Property) { safe.Scope = also(safe.Scope, ForeignScope) }

// foreign tells whether want or a library under it imports foreign code. When none is seen to, it
// also names the dependencies whose sources it could not read.
func (c *closure) foreign(want label, sources map[string]string) (looked, error) {
	for _, lib := range c.reached(want) {
		imports, known := c.imports[lib.pkg]
		if !known {
			var err error

			imports, err = holdsForeign(
				c.root,
				filepath.Join(c.root, filepath.FromSlash(lib.pkg), "src"),
			)
			if err != nil {
				return looked{}, refuse("look for foreign code: %v", err)
			}

			c.imports[lib.pkg] = imports
		}

		if imports {
			return looked{found: true, unchecked: nil}, nil
		}
	}

	return foreignDeps(c.restsOn(want), sources), nil
}

func foreignDeps(deps []string, sources map[string]string) looked {
	var unchecked []string

	seen := map[string]bool{}

	for next := 0; next < len(deps); next++ {
		name, _, _ := strings.Cut(deps[next], " ")
		if seen[name] {
			continue
		}

		seen[name] = true

		dep, err := dependencyForeign(sources[name])
		if dep.foreign {
			return looked{found: true, unchecked: nil}
		}

		if err != nil {
			unchecked = append(unchecked, deps[next])
		}

		deps = append(deps, dep.below...)
	}

	slices.Sort(unchecked)

	return looked{found: false, unchecked: unchecked}
}

func dependencyForeign(root string) (dependency, error) {
	none := dependency{foreign: false, below: nil}
	if root == "" {
		return none, fs.ErrNotExist
	}

	below, err := listedBy(root)
	if err != nil {
		return none, err
	}

	found, err := foreignPackages(root)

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

func foreignPackages(root string) (bool, error) {
	var unread error

	found := false

	err := filepath.WalkDir(root, func(dir string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.IsDir() {
			return err
		}

		build, noBuild := rawBuild(dir)
		if noBuild != nil {
			return nil //nolint:nilerr // only a Bazel package has sources that are built
		}

		found, err = linksForeign(dir, build.text)
		if err != nil {
			unread = err
		}

		if !found {
			found, err = holdsForeign(root, filepath.Join(dir, "src"))
		}

		if found {
			return fs.SkipAll
		}

		return err
	})
	if err != nil {
		return false, fmt.Errorf("look for foreign code: %w", err)
	}

	if found {
		return true, nil
	}

	return false, unread
}

// linksForeign tells whether a rule of a BUILD file links code that is not Rattle.
func linksForeign(dir, text string) (bool, error) {
	build := parseBuild(dir, text)

	for _, one := range build.calls {
		for _, key := range []string{attrForeign, "rust_deps"} {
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

	return false, nil
}

// #[path] makes a module of any file.
func holdsForeign(root, src string) (bool, error) {
	files, err := listForeign(src)
	if err != nil {
		return false, err
	}

	for next := 0; next < len(files.code); next++ {
		source, err := os.ReadFile(files.code[next])
		if err != nil {
			return false, fmt.Errorf("read the sources: %w", err)
		}

		code := bareCode(string(source))
		if declaresForeign(code) || declaresForeign(bareCode(belowShebang(string(source)))) {
			return true, nil
		}

		if pathWord.MatchString(code) {
			files.code, files.others = append(files.code, files.others...), nil
			files.addNamed(root, files.code[next], string(source))
		}
	}

	return false, nil
}

// The compiler skips a shebang line, whose quote would hide what follows.
func belowShebang(source string) string {
	if !strings.HasPrefix(source, "#!") {
		return source
	}

	_, rest, _ := strings.Cut(source, "\n")

	return rest
}

type sourceFiles struct{ code, others []string }

func (f *sourceFiles) addNamed(root, from, source string) {
	for _, found := range quotedPiece.FindAllStringSubmatch(source, -1) {
		file := filepath.Join(filepath.Dir(from), filepath.FromSlash(found[1]))

		rel, err := filepath.Rel(root, file)
		if err != nil || !filepath.IsLocal(rel) || slices.Contains(f.code, file) {
			continue
		}

		info, err := os.Lstat(file) //nolint:gosec // inside the package, as checked above
		if err == nil && info.Mode().IsRegular() {
			f.code = append(f.code, file)
		}
	}
}

func listForeign(src string) (sourceFiles, error) {
	var files sourceFiles

	err := filepath.WalkDir(src, func(file string, entry fs.DirEntry, err error) error {
		switch {
		case os.IsNotExist(err) && file == src:
			return nil
		case err != nil || entry.IsDir():
			return err
		case slices.Contains([]string{".rt", ".rs"}, filepath.Ext(file)):
			files.code = append(files.code, file)
		default:
			files.others = append(files.others, file)
		}

		return nil
	})
	if err != nil {
		return files, fmt.Errorf("list the sources: %w", err)
	}

	return files, nil
}

func bareCode(text string) string {
	var out []byte

	for {
		loc := foreignLexeme.FindStringIndex(text)
		if loc == nil {
			return string(append(out, text...))
		}

		word := text[loc[0]:loc[1]]
		out = append(out, text[:loc[0]]...)
		text = text[loc[1]:]

		raw := strings.HasSuffix(word, "\"") && word[0] != '"'

		switch {
		case word == "/*":
			text = afterComment(text)
		case raw:
			_, text, _ = strings.Cut(text, "\""+strings.Repeat("#", strings.Count(word, "#")))
		case strings.ContainsAny(word[:1], "/\"") || len(word) > 1 && strings.HasSuffix(word, "'"):
		default:
			out = append(out, word...)

			continue
		}

		out = append(out, ' ')
	}
}

func afterComment(text string) string {
	for depth := 1; depth > 0; {
		loc := commentMark.FindStringIndex(text)
		if loc == nil {
			return ""
		}

		if text[loc[0]] == '/' {
			depth++
		} else {
			depth--
		}

		text = text[loc[1]:]
	}

	return text
}

// A macro can build a block from pieces, so there the word extern is enough.
func declaresForeign(code string) bool {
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
