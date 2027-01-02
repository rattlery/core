package cargolist

import (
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

func checkIncludes(files map[string][]byte, folder, name string) error {
	words := codeTokens(string(files[name]))

	for pos := range words {
		read := readsFile(words, pos)
		if !read.named {
			continue
		}

		if !read.plain {
			return hold(RowDataFile, name+" reads a file that it does not name as a text")
		}

		if !includable(files, folder, path.Join(path.Dir(name), read.target), read.target) {
			return hold(RowDataFile, name+" includes "+read.target)
		}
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
	case "include", "include_str", "include_bytes":
		return macroFile(words[pos+1:])
	case "path":
		return attributeFile(words, pos)
	default:
		return noRead()
	}
}

func tokenAt(words []token, pos int) token {
	if pos < len(words) {
		return words[pos]
	}

	return token{kind: kindEnd, text: ""}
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
	attribute := pos > 1 &&
		(words[pos-1].text == "[" || words[pos-1].text == "(" || words[pos-1].text == ",")
	text := tokenAt(words, pos+1+1)

	if !attribute || !markAt(words, pos+1, "=") || text.kind != kindString {
		return noRead()
	}

	return fileRead{target: text.text, named: true, plain: true}
}

// Words, texts and marks of Rust and Rattle code, without comments.
func codeTokens(code string) []token {
	var out []token

	for pos := 0; pos < len(code); {
		rest := code[pos:]

		switch {
		case strings.HasPrefix(rest, "//"):
			end := strings.IndexByte(rest, '\n')
			if end < 0 {
				end = len(rest)
			}

			pos += end
		case strings.HasPrefix(rest, "/*"):
			pos += blockComment(rest)
		case rest[0] == '"':
			read := quotedCode(rest)
			out = append(out, read.one)
			pos += read.length
		case rest[0] == '\'':
			pos += charLength(rest)
		case wordByte(rest[0]):
			read := codeWord(rest)
			out = append(out, read.one)
			pos += read.length
		default:
			if !strings.ContainsRune(" \t\r\n", rune(rest[0])) {
				out = append(out, token{kind: kindMark, text: rest[:1]})
			}

			pos++
		}
	}

	return out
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
	)

	if len(rest) > len("'\\") && rest[1] == '\\' {
		end := strings.IndexByte(rest[afterEscape:], '\'')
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
