package cargolist

import (
	"iter"
	"maps"
	"path"
	"slices"
	"strings"
)

func sourceFolder(name string) bool {
	return name == dirSources || name == dirSpecs || name == dirLemmas || name == dirProofs
}

func compiled(name string) bool {
	ext := path.Ext(name)

	return ext == ".rs" || ext == ".rt"
}

func checkSources(files map[string][]byte, folders map[string]string) error {
	crates := map[string]bool{}
	for _, folder := range folders {
		crates[folder] = true
	}

	for _, name := range slices.Sorted(maps.Keys(files)) {
		parts := strings.Split(name, "/")

		for pos := range len(parts) - 1 {
			folder := path.Join(".", path.Join(parts[:pos]...))
			if !crates[folder] || !sourceFolder(parts[pos]) {
				continue
			}

			err := checkSource(files, folder, name)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

func below(folder, name string) (string, bool) {
	if folder == "." {
		return name, true
	}

	return strings.CutPrefix(name, folder+"/")
}

func checkSource(files map[string][]byte, folder, name string) error {
	rel, _ := below(folder, name)
	top, _, _ := strings.Cut(rel, "/")

	switch {
	case bazelFile(name):
		return hold(RowLayout, name+" is a Bazel file among the sources")
	case top != dirSources && compiled(name):
		return hold(RowLayout, name+" is source code among the proofs")
	case top == dirSources && compiled(name):
		return checkIncludes(files, folder, name)
	default:
		return nil
	}
}

// The tokens that readsFile may look at: the one before, the word itself and the five after it.
const window = 7

func checkIncludes(files map[string][]byte, folder, name string) error {
	words := append(make([]token, 0, window), noToken())

	var err error

	each := func() {
		if err == nil {
			err = checkRead(files, folder, name, words)
		}

		words = append(words[:0], words[1:]...)
	}

	for one := range codeTokens(string(files[name])) {
		words = append(words, one)
		if len(words) == window {
			each()
		}
	}

	for len(words) > 1 {
		each()
	}

	return err
}

func checkRead(files map[string][]byte, folder, name string, words []token) error {
	read := readsFile(words, 1)
	if !read.named {
		return nil
	}

	if !read.plain {
		return hold(RowDataFile, name+" reads a file that it does not name as a text")
	}

	if !includable(files, folder, path.Join(path.Dir(name), read.target), read.target) {
		return hold(RowDataFile, name+" includes "+read.target)
	}

	return nil
}

func includable(files map[string][]byte, folder, joined, target string) bool {
	rel, inside := below(folder, joined)
	top, _, _ := strings.Cut(rel, "/")

	return !strings.HasPrefix(target, "/") && !strings.Contains(target, "\\") && inside &&
		sourceFolder(
			top,
		) && files[joined] != nil && (compiled(joined) || path.Ext(joined) == proofExt)
}

type fileRead struct {
	target       string
	named, plain bool
}

func noRead() fileRead {
	return fileRead{target: "", named: false, plain: false}
}

func readsFile(words []token, pos int) fileRead {
	if words[pos].kind != kindWord {
		return noRead()
	}

	switch words[pos].text {
	case wordInclude, "include_str", "include_bytes":
		return macroFile(words[pos+1:])
	case "path":
		return attributeFile(words, pos)
	default:
		return noRead()
	}
}

func noToken() token {
	return token{kind: kindEnd, text: ""}
}

func tokenAt(words []token, pos int) token {
	if pos < len(words) {
		return words[pos]
	}

	return noToken()
}

func markAt(words []token, pos int, marks ...string) bool {
	one := tokenAt(words, pos)

	return one.kind == kindMark && slices.Contains(marks, one.text)
}

// What follows the name of an include macro: !, a bracket, one text, maybe a comma, the closing bracket.
func macroFile(rest []token) fileRead {
	const (
		open, text, end = 1, 2, 3
	)

	if !markAt(rest, 0, "!") || !markAt(rest, open, "(", "[", "{") {
		return noRead()
	}

	last := end
	if markAt(rest, last, ",") {
		last++
	}

	one := tokenAt(rest, text)

	plain := one.kind == kindString && markAt(rest, last, ")", "]", "}")

	return fileRead{target: one.text, named: true, plain: plain}
}

func attributeFile(words []token, pos int) fileRead {
	attribute := pos > 0 &&
		(words[pos-1].text == "[" || words[pos-1].text == "(" || words[pos-1].text == ",")
	text := tokenAt(words, pos+1+1)

	if !attribute || !markAt(words, pos+1, "=") || text.kind != kindString {
		return noRead()
	}

	return fileRead{target: text.text, named: true, plain: true}
}

// Words, texts and marks of Rust and Rattle code, without comments, one at a time: a file of marks alone has as
// many tokens as bytes.
func codeTokens(code string) iter.Seq[token] {
	return func(yield func(token) bool) {
		for pos := 0; pos < len(code); {
			read := codeToken(code[pos:])
			if read.one.kind != kindEnd && !yield(read.one) {
				return
			}

			pos += read.length
		}
	}
}

func noLexeme(length int) lexeme {
	return lexeme{one: noToken(), length: length}
}

// The token at the start of the text, or none for what is skipped.
func codeToken(rest string) lexeme {
	switch {
	case strings.HasPrefix(rest, "//"):
		end := strings.IndexByte(rest, '\n')
		if end < 0 {
			end = len(rest)
		}

		return noLexeme(end)
	case strings.HasPrefix(rest, "/*"):
		return noLexeme(blockComment(rest))
	case rest[0] == '"':
		return quotedCode(rest)
	case rest[0] == '\'':
		return noLexeme(charLength(rest))
	case wordByte(rest[0]):
		return codeWord(rest)
	case strings.ContainsRune(" \t\r\n", rune(rest[0])):
		return noLexeme(1)
	default:
		return lexeme{one: token{kind: kindMark, text: rest[:1]}, length: 1}
	}
}

func blockComment(rest string) int {
	depth := 0

	for pos := 0; pos < len(rest)-1; pos++ {
		switch rest[pos : pos+len("/*")] {
		case "/*":
			depth++
			pos++
		case "*/":
			depth--
			pos++

			if depth == 0 {
				return pos + 1
			}
		default:
		}
	}

	return len(rest)
}

type lexeme struct {
	one    token
	length int
}

func textLexeme(text string, length int) lexeme {
	return lexeme{one: token{kind: kindString, text: text}, length: length}
}

func quotedCode(rest string) lexeme {
	for pos := 1; pos < len(rest); pos++ {
		switch rest[pos] {
		case '\\':
			pos++
		case '"':
			return textLexeme(rest[1:pos], pos+1)
		default:
		}
	}

	return textLexeme("", len(rest))
}

func charLength(rest string) int {
	const (
		afterEscape = len(`'\n`) - 1
		longest     = len(`'𝄞'`)
		escaped     = len(`'\u{10FFFF}'`)
	)

	if len(rest) > len("'\\") && rest[1] == '\\' {
		end := strings.IndexByte(rest[afterEscape:min(len(rest), escaped)], '\'')
		if end >= 0 {
			return afterEscape + end + 1
		}
	}

	for pos := len("'x"); pos < min(len(rest), longest); pos++ {
		if rest[pos] == '\'' {
			return pos + 1
		}
	}

	return 1
}

// A word, or a raw text such as r#"..."#.
func codeWord(rest string) lexeme {
	pos := 0
	for pos < len(rest) && wordByte(rest[pos]) {
		pos++
	}

	word := rest[:pos]
	if word == "r" || word == "br" || word == "cr" {
		hashes := len(rest[pos:]) - len(strings.TrimLeft(rest[pos:], "#"))
		open := pos + hashes

		if open < len(rest) && rest[open] == '"' {
			closing := "\"" + strings.Repeat("#", hashes)

			end := strings.Index(rest[open+1:], closing)
			if end < 0 {
				return textLexeme("", len(rest))
			}

			return textLexeme(rest[open+1:open+1+end], open+1+end+len(closing))
		}
	}

	return lexeme{one: token{kind: kindWord, text: word}, length: pos}
}
