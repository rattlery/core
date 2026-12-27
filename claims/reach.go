package claims

import (
	"bytes"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var (
	cfgOuter = regexp.MustCompile(`#\s*\[\s*cfg`)
	cfgInner = regexp.MustCompile(`#\s*!\s*\[\s*cfg`)
	cfgTest  = regexp.MustCompile(`#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]`)
	onlyTest = regexp.MustCompile(`#\s*!\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]`)
	// Without crate_features an attribute under a feature is never there.
	featureAttr = regexp.MustCompile(`#\s*!?\s*\[\s*cfg_attr\s*\(\s*feature\s*=\s*,`)
	modDecl     = regexp.MustCompile(`\bmod\s+(?:r#)?(\w+)\s*([;{])`)
	beforeItem  = regexp.MustCompile(`^(?:pub\b\s*(?:\([^()]*\))?\s*|'\w+\s*:\s*)`)
	modifier    = regexp.MustCompile(`^(?:final|default)\s+\w`)
	itemStart   = regexp.MustCompile(`^(\w*)\s*(\{|\w*)`)
	macroStart  = regexp.MustCompile(`^(?:::\s*)?(?:r#)?(\w+)(?:\s*::\s*(?:r#)?\w+)*\s*!(?:[^=]|$)`)
	itemGoesOn  = regexp.MustCompile(`^\s*(?:[>,.?=|]|else\b|as\b|in\b)`)
)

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

// source is one file of a crate, with only what is sure to be compiled in text.
type source struct {
	text      string
	why       string
	functions []*function
	marks     []string
	calls     []string
	inner     []string
	split     []string
	defines   []string
	// imports are what a file brings in from other crates, also under a cfg.
	imports []string
	renames []rename
	line    int
	spared  spared
}

// readSource blanks what the source alone cannot show to be compiled: cfg items.
func readSource(raw string, features []string) *source {
	read := readRust(raw)
	text := read.out
	kept := func(at int) bool { return !rustSpace(text[at]) }

	if len(features) == 0 {
		blankFeatureAttributes(text)
	}

	imports, renames := foreignNames(string(text)), renamesIn(string(text))

	blankItems(text, cfgTest, read.braces)
	blankModules(text, onlyTest)

	out := &source{
		text: "", functions: nil, marks: nil, why: read.why, line: read.line,
		calls: words(read.calls, kept), inner: words(read.inner, kept), defines: nil,
		split:  words(read.split, kept),
		spared: read.spared(kept), imports: imports, renames: renames,
	}
	modules := len(modDecl.FindAllIndex(text, -1))

	blankModules(text, cfgInner)
	blankItems(text, cfgOuter, read.braces)

	out.text, out.defines = string(text), words(read.defines, kept)
	out.spared.unread = out.spared.unread || read.why != "" ||
		len(modDecl.FindAllIndex(text, -1)) < modules
	out.functions = slices.DeleteFunc(read.functions, func(one *function) bool {
		return !kept(one.at)
	})

	out.marks = words(read.crate, kept)

	return out
}

func blankFeatureAttributes(text []byte) {
	for _, loc := range featureAttr.FindAllIndex(text, -1) {
		if !rustSpace(text[loc[0]]) {
			open := loc[0] + bytes.IndexByte(text[loc[0]:loc[1]], '[')
			blankRange(text, loc[0], groupEnd(text, open))
		}
	}
}

func words(tokens []rustToken, kept func(at int) bool) []string {
	var out []string

	for _, one := range tokens {
		if kept(one.at) {
			out = append(out, one.text)
		}
	}

	return out
}

// around is a module, or the file, with where its text starts and how deep that is.
type around struct {
	from  int
	depth int
	under bool
}

type span struct {
	from int
	end  int
}

// blankModules blanks the text of each module that has such an attribute inside, or of the file.
func blankModules(text []byte, under *regexp.Regexp) {
	marks := map[int]bool{}

	for _, loc := range under.FindAllIndex(text, -1) {
		marks[loc[0]] = true
	}

	if len(marks) == 0 {
		return
	}

	found := modulesWith(text, marks)
	slices.SortFunc(found, func(a, b span) int { return a.from - b.from })

	end := 0

	for _, one := range found {
		if one.from >= end {
			end = one.end
			blankRange(text, one.from, end)
		}
	}
}

func moduleBraces(text []byte) map[int]bool {
	opens := map[int]bool{}

	for _, loc := range modDecl.FindAllSubmatchIndex(text, -1) {
		opens[loc[4]] = text[loc[4]] == '{'
	}

	return opens
}

func modulesWith(text []byte, marks map[int]bool) []span {
	opens := moduleBraces(text)
	open, found := []around{{from: 0, depth: 0, under: false}}, []span{}
	depth := 0

	for pos, char := range text {
		last := &open[len(open)-1]
		last.under = last.under || marks[pos]
		depth += nesting(char)

		switch {
		case opens[pos]:
			open = append(open, around{from: pos + 1, depth: depth, under: false})
		case len(open) > 1 && depth < last.depth:
			if last.under {
				found = append(found, span{from: last.from, end: pos})
			}

			open = open[:len(open)-1]
		default:
		}
	}

	for _, one := range open {
		if one.under {
			found = append(found, span{from: one.from, end: len(text)})
		}
	}

	return found
}

func blankItems(text []byte, under *regexp.Regexp, braces map[int]braceKind) {
	for _, loc := range under.FindAllIndex(text, -1) {
		if text[loc[0]] == '#' {
			blankRange(text, loc[0], itemEnd(text, loc[0], braces))
		}
	}
}

func blankRange(text []byte, from, end int) {
	for pos := from; pos < end; pos++ {
		if text[pos] != '\n' {
			text[pos] = ' '
		}
	}
}

// groupEnd gives the offset after the bracket that closes the one at start.
func groupEnd(text []byte, start int) int {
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

func attributesEnd(text []byte, pos int) int {
	for pos < len(text) && (text[pos] == '#' || rustSpace(text[pos])) {
		pos++

		if pos < len(text) && text[pos] == '[' {
			pos = groupEnd(text, pos)
		}
	}

	return pos
}

// itemKind tells which braces end an item.
type itemKind int

const (
	// endsPlain is an item that ends at a semicolon or with the group it is in.
	endsPlain itemKind = iota
	endsBraced
	endsMacro
	// endsHead is an expression with another before its braces.
	endsHead
)

func (k itemKind) endedBy(brace braceKind) bool {
	return k == endsMacro || k == endsBraced && brace != braceMacro ||
		k == endsHead && brace == braceBody
}

// itemEnd passes over the attributes at start and what they are on.
func itemEnd(text []byte, start int, braces map[int]braceKind) int {
	pos := attributesEnd(text, start)
	kind := kindOf(text[pos:])

	for pos < len(text) {
		switch text[pos] {
		case ';':
			return pos + 1
		case ')', ']', '}':
			return pos
		case '(', '[', '{':
			end := groupEnd(text, pos)
			if text[pos] == '{' && kind.endedBy(braces[pos]) && !itemGoesOn.Match(text[end:]) {
				return end
			}

			pos = end
		default:
			pos++
		}
	}

	return len(text)
}

func startsMacro(text []byte) bool {
	found := macroStart.FindSubmatch(text)
	if found == nil {
		return false
	}

	name := string(found[1])

	return slices.Contains([]string{"self", "super", wordCrate}, name) ||
		!strings.Contains(rustKeywords, " "+name+" ")
}

func kindOf(text []byte) itemKind {
	text = text[len(beforeItem.Find(text)):]
	if loc := modifier.FindIndex(text); loc != nil {
		text = text[loc[1]-1:]
	}

	if startsMacro(text) {
		return endsMacro
	}

	found := itemStart.FindSubmatch(text)
	next := string(found[2])
	braced := false

	switch string(found[1]) {
	case "":
		braced = next == "{"
	case "const":
		braced = slices.Contains([]string{"{", wordFn, "unsafe", "async", wordExtern}, next)
	case "asm":
		braced = next == wordFn
	case wordFn,
		"struct",
		"enum",
		"union",
		wordTrait,
		"impl",
		wordMod,
		wordExtern,
		"unsafe",
		"async",
		"safe",
		"auto",
		"loop":
		braced = true
	case "if", "match", "while", wordFor:
		return endsHead
	default:
	}

	if braced {
		return endsBraced
	}

	return endsPlain
}

// reachable gives the files under src that mod declarations lead to from the library's root, and
// whether they name a module that is not among them.
func reachable(dir, root string, features []string) (map[string]*source, bool) {
	src := filepath.Join(dir, "src")
	found := map[string]*source{}
	todo := []string{rootModule}
	named := map[string]bool{}
	unread := false

	for len(todo) > 0 {
		stem := todo[0]
		todo = todo[1:]

		if named[stem] {
			continue
		}

		named[stem] = true

		rel := onlyFile(src, stem)

		if stem == rootModule && root != "" {
			rel = root
		}

		raw, err := os.ReadFile( //nolint:gosec // the package folder
			filepath.Join(src, filepath.FromSlash(rel)),
		)
		if rel == "" || err != nil {
			unread = true

			continue
		}

		found[rel] = readSource(withoutPreamble(rel, string(raw)), features)
		stems, elsewhere := declared(rel, found[rel].text)
		todo = append(todo, stems...)
		unread = unread || elsewhere
	}

	return found, unread
}

// plainModules refuses a lib file below the root that declares a module in a file of its own, since
// nothing says whether that file sits beside it or in a lib folder.
func plainModules(dir, root string) error {
	sources, _ := reachable(dir, root, nil)

	for rel, one := range sources {
		if strings.TrimSuffix(path.Base(rel), path.Ext(rel)) != rootModule || path.Dir(rel) == "." {
			continue
		}

		if stems, _ := declared(rel, one.text); len(stems) > 0 {
			return refuse(
				"%s declares a module in a file of its own",
				quoted("src/"+rel, quotedPath),
			)
		}
	}

	return nil
}

// onlyFile gives the file of a module, or nothing where there are two, of which srcs picks the one
// that is built.
func onlyFile(src, stem string) string {
	found := ""

	for _, end := range []string{".rt", extRust, "/mod.rt", "/mod.rs"} {
		_, err := os.Stat(filepath.Join(src, filepath.FromSlash(stem+end)))
		if err != nil {
			continue
		}

		if found != "" {
			return ""
		}

		found = stem + end
	}

	return found
}

type inline struct {
	folder string
	depth  int
}

// folderOf gives where the modules of a file have theirs.
func folderOf(rel string) string {
	stem := strings.TrimSuffix(rel, path.Ext(rel))
	if name := path.Base(stem); name == rootModule || name == "mod" {
		return path.Dir(rel)
	}

	return stem
}

// declared gives the modules in files of their own, without their endings, and whether an
// attribute puts one elsewhere.
func declared(rel, text string) ([]string, bool) {
	inside := []inline{{folder: folderOf(rel), depth: 0}}
	stems, elsewhere := []string{}, false
	depth, from := 0, 0

	for _, loc := range modDecl.FindAllStringSubmatchIndex(text, -1) {
		between := text[from:loc[0]]
		from = loc[1]

		for pos := range len(between) {
			depth += nesting(between[pos])
			if last := len(inside) - 1; last > 0 && inside[last].depth > depth {
				inside = inside[:last]
			}
		}

		folder := inside[len(inside)-1].folder
		if len(folder) < longestFolder {
			folder = path.Join(folder, text[loc[2]:loc[3]])
		}

		switch {
		case text[loc[4]] == '{':
			depth++
			inside = append(inside, inline{folder: folder, depth: depth})
		case strings.Contains(between[strings.LastIndexAny(between, "{};")+1:], "path"):
			elsewhere = true
		default:
			stems = append(stems, folder)
		}
	}

	return stems, elsewhere
}

// longestFolder is more than any path in an archive.
const longestFolder = 1000

func nesting(char byte) int {
	switch char {
	case '{':
		return 1
	case '}':
		return -1
	default:
		return 0
	}
}
