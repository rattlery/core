package claims

import (
	"bytes"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

var (
	cfgOuter = regexp.MustCompile(`#\s*\[\s*cfg`)
	cfgInner = regexp.MustCompile(`#\s*!\s*\[\s*cfg`)
	// No library may set crate_features, so an attribute under a feature is never there.
	featureAttr = regexp.MustCompile(`#\s*!?\s*\[\s*cfg_attr\s*\(\s*feature\s*=\s*,`)
	macroOpen   = regexp.MustCompile(`\w!\s*(?:\w+\s*)?[({\[]`)
	modDecl     = regexp.MustCompile(`\bmod\s+(?:r#)?(\w+)\s*([;{])`)
	clauseNext  = regexp.MustCompile(
		`^\s*(?:(?:requires|ensures|total_if|panics_only_if|canceled|always|spec|ghost)\b[^{};]*)?\{`,
	)
	rawString = regexp.MustCompile(`^[bc]?r(#*)"`)
	charText  = regexp.MustCompile(`^'(?:\\[^\n']+|[^\\'\n])'`)
)

// mask blanks comments and literals, keeping every offset. Block comments nest.
func mask(text, open, shut, line string, chars bool) string {
	out := []byte(text)

	for pos := 0; pos < len(text); {
		end := pos + skipLength(text[pos:], open, shut, line, chars)
		if end == pos {
			_, size := utf8.DecodeRuneInString(text[pos:])
			pos += max(size, wordLength(text[pos:]))

			continue
		}

		for ; pos < end; pos++ {
			if out[pos] != '\n' {
				out[pos] = ' '
			}
		}
	}

	return string(out)
}

func wordLength(text string) int {
	length := 0
	for length < len(text) && isWord(text[length]) {
		length++
	}

	return length
}

func isWord(char byte) bool {
	return char == '_' || char >= '0' && char <= '9' ||
		char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z'
}

func skipLength(text, open, shut, line string, chars bool) int {
	switch {
	case strings.HasPrefix(text, line):
		if end := strings.IndexByte(text, '\n'); end >= 0 {
			return end
		}

		return len(text)
	case strings.HasPrefix(text, open):
		return commentLength(text, open, shut)
	case text[0] == '"':
		return quotedLength(text)
	case chars && rawString.MatchString(text):
		found := rawString.FindStringSubmatch(text)

		return through(text, len(found[0]), "\""+found[1])
	case chars && text[0] == '\'':
		return len(charText.FindString(text))
	default:
		return 0
	}
}

func through(text string, from int, mark string) int {
	if end := strings.Index(text[from:], mark); end >= 0 {
		return from + end + len(mark)
	}

	return len(text)
}

func commentLength(text, open, shut string) int {
	depth := 0

	for pos := 0; pos < len(text); pos++ {
		switch {
		case strings.HasPrefix(text[pos:], open):
			depth++
			pos += len(open) - 1
		case strings.HasPrefix(text[pos:], shut):
			depth--
			pos += len(shut) - 1

			if depth == 0 {
				return pos + 1
			}
		default:
		}
	}

	return len(text)
}

func quotedLength(text string) int {
	for pos := 1; pos < len(text); pos++ {
		switch text[pos] {
		case '\\':
			pos++
		case '"':
			return pos + 1
		default:
		}
	}

	return len(text)
}

// compiled blanks what the source alone cannot show to be compiled: cfg items and macro arguments.
func compiled(raw string) string {
	text := []byte(mask(raw, "/*", "*/", "//", true))
	for _, loc := range featureAttr.FindAllIndex(text, -1) {
		open := loc[0] + bytes.IndexByte(text[loc[0]:loc[1]], '[')
		blankRange(text, loc[0], groupEnd(string(text), open))
	}

	if cfgInner.Match(text) {
		return strings.Repeat(" ", len(text))
	}

	for _, loc := range cfgOuter.FindAllIndex(text, -1) {
		blankRange(text, loc[0], itemEnd(string(text), loc[0]))
	}

	for _, loc := range macroOpen.FindAllIndex(text, -1) {
		blankRange(text, loc[1], groupEnd(string(text), loc[1]-1))
	}

	return string(text)
}

func blankRange(text []byte, from, end int) {
	for pos := from; pos < end; pos++ {
		if text[pos] != '\n' {
			text[pos] = ' '
		}
	}
}

// groupEnd gives the offset after the bracket that closes the one at start.
func groupEnd(text string, start int) int {
	depth := 0

	for pos := start; pos < len(text); pos++ {
		switch text[pos] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return pos + 1
			}
		default:
		}
	}

	return len(text)
}

func bracket(char byte) int {
	switch char {
	case '(', '[':
		return 1
	case ')', ']':
		return -1
	default:
		return 0
	}
}

func itemEnd(text string, start int) int {
	depth := 0

	for pos := start; pos < len(text); pos++ {
		depth += bracket(text[pos])

		switch text[pos] {
		case ';':
			if depth == 0 {
				return pos + 1
			}
		case '}':
			return pos
		case '{':
			end := groupEnd(text, pos)
			if depth == 0 && !clauseNext.MatchString(text[end:]) {
				return end
			}

			pos = end - 1
		default:
		}
	}

	return len(text)
}

// reachable gives the files under src that mod declarations lead to from the library's root.
func reachable(dir string) map[string]string {
	src := filepath.Join(dir, "src")
	found := map[string]string{}
	todo := []string{"lib.rt", "lib.rs"}

	for len(todo) > 0 {
		rel := todo[0]
		todo = todo[1:]

		if _, seen := found[rel]; seen || twice(src, rel) {
			continue
		}

		raw, err := os.ReadFile( //nolint:gosec // the package folder
			filepath.Join(src, filepath.FromSlash(rel)),
		)
		if err != nil {
			continue
		}

		found[rel] = compiled(string(raw))
		todo = append(todo, declared(rel, found[rel])...)
	}

	return found
}

// plainModules refuses a lib file below the root that declares a module in a file of its own, since
// nothing says whether that file sits beside it or in a lib folder.
func plainModules(dir string) error {
	for rel, text := range reachable(dir) {
		stem := strings.TrimSuffix(path.Base(rel), path.Ext(rel))
		if stem == rootModule && path.Dir(rel) != "." && len(declared(rel, text)) > 0 {
			return refuse("src/%.100q declares a module in a file of its own", rel)
		}
	}

	return nil
}

// twice tells a module with two files, of which srcs picks the one that is built.
func twice(src, rel string) bool {
	stem := strings.TrimSuffix(strings.TrimSuffix(rel, path.Ext(rel)), "/mod")
	files := 0

	for _, end := range []string{".rt", ".rs", "/mod.rt", "/mod.rs"} {
		_, err := os.Stat(filepath.Join(src, filepath.FromSlash(stem+end)))
		if err == nil {
			files++
		}
	}

	return files > 1
}

type inline struct {
	name string
	from int
	end  int
}

func declared(rel, text string) []string {
	base := path.Dir(rel)
	if stem := strings.TrimSuffix(path.Base(rel), path.Ext(rel)); !slices.Contains(
		[]string{rootModule, "mod"}, stem,
	) {
		base = path.Join(base, stem)
	}

	var (
		inside []inline
		files  []string
	)

	for _, loc := range modDecl.FindAllStringSubmatchIndex(text, -1) {
		name := text[loc[2]:loc[3]]
		if text[loc[4]] == '{' {
			inside = append(inside, inline{name: name, from: loc[4], end: groupEnd(text, loc[4])})

			continue
		}

		head := text[:loc[0]]
		if strings.Contains(head[strings.LastIndexAny(head, "{};")+1:], "path") {
			continue
		}

		folder := base

		for _, mod := range inside {
			if loc[0] > mod.from && loc[0] < mod.end {
				folder = path.Join(folder, mod.name)
			}
		}

		stem := path.Join(folder, name)
		files = append(files, stem+".rt", stem+".rs", stem+"/mod.rt", stem+"/mod.rs")
	}

	return files
}
