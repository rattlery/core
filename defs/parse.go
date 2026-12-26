package defs

import (
	"slices"
	"strings"
	"unicode"

	"github.com/rattlery/core/internal/hook"
)

const (
	maxBlocks = 32
	maxScope  = 1000
	// lineCost is what a line costs of a Set's budget beyond its bytes.
	lineCost = 32
)

const (
	wordMod    = "mod"
	wordMutual = "mutual"
	wordFrom   = "from"
	wordUse    = "use"
	wordOpen   = "open"
	wordWhere  = "where"
	wordPub    = "pub"

	wordUnfoldable = "unfoldable"
	wordUnfolding  = "unfolding"
	glob           = "*"
)

type line struct {
	code   string
	start  int
	end    int
	indent int
}

type block struct {
	name   string
	header int
	body   int
	// opens is how many "open" statements stood before the block.
	opens int
}

type item struct {
	word  string
	name  string
	kind  string
	lines []line
	depth int
}

type reader struct {
	set    *Set
	module *module
	number map[int]int
	file   string
	full   string
	raw    string
	plain  string
	blocks []block
	open   item
	// replays is how deep lines are being read again.
	replays int
}

func (s *Set) file(file, text string) {
	names := s.moduleNames(file)
	mod := &module{names: map[string]int{}, imports: newImports()}

	for _, name := range names {
		if _, twice := s.modules[name]; twice {
			s.modules[name] = nil

			continue
		}

		s.modules[name] = mod
	}

	code, plain := hook.ReadAntt(text)
	read := &reader{
		set:    s,
		module: mod,
		file:   file,
		full:   names[0],
		raw:    text,
		plain:  plain,
		open:   item{word: "", name: "", kind: "", lines: nil, depth: 0},
		blocks: []block{
			{name: "", header: -1, body: 0, opens: 0},
		},
		number:  map[int]int{},
		replays: 0,
	}
	start, count := 0, 0

	for raw := range strings.Lines(code) {
		seen := strings.TrimRight(raw, " \t\r\n")
		count++

		if trimmed := strings.TrimLeft(seen, " \t"); trimmed != "" {
			read.number[start] = count
			read.line(line{
				code:   trimmed,
				start:  start,
				end:    start + len(seen),
				indent: len(seen) - len(trimmed),
			})
		}

		start += len(raw)
	}

	read.close()
}

func (r *reader) line(one line) {
	if !r.set.spend(len(one.code) + lineCost) {
		return
	}

	if r.open.word != "" && r.goesOn(one) {
		r.open.lines = append(r.open.lines, one)
		r.open.depth += brackets(one.code)

		return
	}

	r.close()

	for len(r.blocks) > 1 {
		top := &r.blocks[len(r.blocks)-1]
		if top.body < 0 && one.indent > top.header {
			top.body = one.indent
		}

		if top.body >= 0 && one.indent >= top.body {
			break
		}

		r.module.imports.open = r.module.imports.open[:top.opens:top.opens]
		r.blocks = r.blocks[:len(r.blocks)-1]
	}

	r.open = start(one)
}

func (r *reader) goesOn(one line) bool {
	first := r.open.lines[0]

	switch {
	case r.open.depth > 0 || one.indent > first.indent:
		return true
	case one.indent < first.indent:
		return false
	case tail(one.code):
		return true
	case r.open.word == KindDef && unfolding(one.code):
		return true
	default:
		return r.open.name != "" && equation(one.code, r.open.name)
	}
}

// tail tells a line that cannot start anything.
func tail(code string) bool {
	return strings.ContainsAny(code[:1], ")]}|") || strings.HasPrefix(code, "⦄") ||
		strings.HasPrefix(code, "→") || code == wordWhere
}

// unfolding tells the line that stands between a type and its equations.
func unfolding(code string) bool {
	word, _ := firstWord(code)

	return word == wordUnfolding
}

func equation(code, name string) bool {
	rest, ok := strings.CutPrefix(code, name)

	return ok && (rest == "" || strings.ContainsAny(rest[:1], " \t=([{"))
}

func start(one line) item {
	out := item{word: "", name: "", kind: KindDef, lines: []line{one}, depth: brackets(one.code)}
	rest := modified(one.code, &out)
	word, after := firstWord(rest)

	switch word {
	case "data", KindInductive:
		out.kind = KindInductive
	case "record", KindStructure:
		out.kind = KindStructure
	case KindTheorem, "lemma":
		out.kind = KindTheorem
	case KindDef:
	case wordMod, wordMutual, wordFrom, wordUse, wordOpen, wordUnfolding, "ruleset":
		out.word = word

		return out
	default:
		out.word, out.name = KindDef, word
		if word == "" || !declares(strings.TrimLeft(after, " \t")) {
			out.word, out.name = "other", ""
		}

		return out
	}

	out.word = KindDef
	out.name, _ = firstWord(after)

	return out
}

// modified drops the words before a declaration, and notes an abbrev.
func modified(code string, out *item) string {
	for {
		word, after := firstWord(code)

		switch word {
		case wordPub, wordUnfoldable, "private":
		case KindAbbrev:
			out.kind = KindAbbrev
		default:
			return code
		}

		code = after
	}
}

func declares(after string) bool {
	return after == "" || strings.ContainsAny(after[:1], ":={(") || strings.HasPrefix(after, "⦃") ||
		strings.Contains(after, " =") || strings.Contains(after, " :")
}

func firstWord(text string) (word, rest string) { //nolint:nonamedreturns // tells the two apart
	text = strings.TrimLeft(text, " \t")
	end := strings.IndexFunc(text, func(char rune) bool {
		return unicode.IsSpace(char) || strings.ContainsRune("(){}[]⦃⦄;,:@=", char)
	})

	if end < 0 {
		return text, ""
	}

	return text[:end], text[end:]
}

func brackets(code string) int {
	depth := 0

	for _, char := range code {
		depth += bracket(char)
	}

	return depth
}

func bracket(char rune) int {
	switch char {
	case '(', '[', '{', '⦃':
		return 1
	case ')', ']', '}', '⦄':
		return -1
	default:
		return 0
	}
}

func (r *reader) close() {
	one := r.open
	r.open = item{word: "", name: "", kind: "", lines: nil, depth: 0}

	switch one.word {
	case wordMod:
		r.namespace(&one)
	case wordMutual:
		r.push("", one.lines[0].indent)
		r.replay(one.lines[1:])
	case wordFrom, wordUse, wordOpen:
		r.module.imports.add(r.text(one.lines), r.full)

		if r.module.imports.count >= maxImports {
			r.set.incomplete = true
		}
	case KindDef:
		r.define(&one)
	default:
	}
}

func (r *reader) replay(lines []line) {
	if r.replays >= maxBlocks {
		r.set.incomplete = true

		return
	}

	r.replays++

	for _, one := range lines {
		r.line(one)
	}

	r.close()
	r.replays--
}

func (r *reader) push(name string, header int) {
	if len(r.blocks) >= maxBlocks {
		r.set.incomplete = true

		return
	}

	opens := len(r.module.imports.open)
	r.blocks = append(r.blocks, block{name: name, header: header, body: -1, opens: opens})
}

// namespace opens the block of a "mod X where", or notes the file that a "mod X" stands for.
func (r *reader) namespace(one *item) {
	_, rest := firstWord(strings.TrimPrefix(one.lines[0].code, wordPub+" "))
	name, _ := firstWord(rest)

	depth := 0

	for index, part := range one.lines {
		opens := false

		for word := range strings.FieldsSeq(part.code) {
			depth += brackets(word)
			opens = opens || depth <= 0 && word == wordWhere
		}

		if opens {
			if name == "_" {
				name = ""
			}

			r.push(name, one.lines[0].indent)
			r.replay(one.lines[index+1:])

			return
		}
	}
}

func (r *reader) text(lines []line) string {
	return strings.ReplaceAll(r.plain[lines[0].start:lines[len(lines)-1].end], "\x00", " ")
}

func (r *reader) define(one *item) {
	if one.name == "" {
		return
	}

	if len(r.set.all) >= MaxDefs {
		r.set.incomplete = true

		return
	}

	scope := r.scope()
	lines := one.lines
	kind := one.kind
	first, last := lines[0], lines[len(lines)-1]
	end := last.end

	if kind == KindTheorem {
		// A "let" holds an "=" that starts no proof, so such a statement is kept whole.
		if statement, proof := split(lines, one.name); !letWord.MatchString(joined(statement)) {
			last = statement[len(statement)-1]
			end = last.end

			if proof >= 0 {
				end = proof
			}
		}
	}

	local := strings.Join(append(slices.Clone(scope), one.name), ".")
	index := len(r.set.all)

	if !r.set.spend(len(r.full) + len(local)) {
		return
	}

	if _, twice := r.module.names[local]; twice {
		index = -1
	}

	r.module.names[local] = index
	r.set.all = append(r.set.all, found{
		def: Def{
			Name: r.full + "." + local, Kind: kind, File: r.file,
			Text:  strings.TrimRight(r.raw[first.start:end], " \t\r\n"),
			First: r.number[first.start], Last: r.number[last.start],
		},
		module: r.module, imports: r.module.imports, scope: scope, members: members(kind, lines),
	})
}

// members gives the names on the first level inside a data type or a record.
func members(kind string, lines []line) map[string]bool {
	if kind != KindInductive && kind != KindStructure {
		return nil
	}

	out := map[string]bool{}
	level, depth := 0, brackets(lines[0].code)

	for _, one := range lines[1:] {
		if depth <= 0 && one.indent > lines[0].indent && (level == 0 || one.indent == level) {
			level = one.indent

			code := strings.TrimPrefix(one.code, "|")

			name, after := firstWord(code)
			if name == wordPub {
				name, _ = firstWord(after)
			}

			out[name] = true
		}

		depth += brackets(one.code)
	}

	return out
}

func (r *reader) scope() []string {
	var scope []string

	size := 0

	for _, part := range r.blocks {
		switch {
		case part.name == "":
		case size+len(part.name) >= maxScope:
			r.set.incomplete = true
		default:
			scope = append(scope, part.name)
			size += len(part.name)
		}
	}

	return scope
}

func joined(lines []line) string {
	parts := make([]string, len(lines))
	for at, one := range lines {
		parts[at] = one.code
	}

	return strings.Join(parts, " ")
}

// split gives the lines of the statement, and the offset of an "=" that starts a proof in them.
func split(
	lines []line,
	name string,
) (statement []line, proof int) { //nolint:nonamedreturns // tells the two apart
	depth := 0

	for index, one := range lines {
		if index > 0 && depth <= 0 && one.indent == lines[0].indent &&
			(equation(one.code, name) || unfolding(one.code)) {
			return lines[:index], -1
		}

		var pos int

		if pos, depth = proofStart(one.code, depth); pos >= 0 {
			return lines[:index+1], one.start + one.indent + pos
		}
	}

	return lines, -1
}

// proofStart finds an "=" outside all brackets, and counts the depth on the way.
func proofStart(
	code string,
	depth int,
) (at, after int) { //nolint:nonamedreturns // tells the two apart
	for pos, char := range code {
		depth += bracket(char)

		if char == '=' && depth <= 0 && alone(code, pos) {
			return pos, depth
		}
	}

	return -1, depth
}

func alone(code string, pos int) bool {
	return (pos == 0 || code[pos-1] == ' ') && (pos+1 == len(code) || code[pos+1] == ' ')
}
