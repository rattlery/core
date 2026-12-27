package defs

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rattlery/core/internal/hook"
)

const (
	wordUse     = "use"
	wordFrom    = "from"
	wordMod     = "mod"
	wordPub     = "pub"
	wordAbbrev  = "abbrev"
	wordWhere   = "where"
	wordAs      = "as"
	wordUnfold  = "unfolding"
	wordRecord  = "record"
	wordExample = "instance"
	glob        = "*"
	hole        = "◌"

	maxDepth = 16
	maxQuote = 60
	// maxWord bounds the characters of a dotted name, which every import and member repeats.
	maxWord = 256
	// maxHead bounds the characters of a head in Within, which every definition below repeats.
	maxHead = 512
)

// marking are the words that may stand before a declaration.
const marking = " pub abbrev unfoldable "

// foreign are the words that start a declaration which the reader does not understand.
const foreign = " infix infixl infixr instance instances axiom ruleset pattern module open "

// reserved are the words that cannot be the name of a definition.
const reserved = foreign + " use from mod mutual data record unfolding abbrev unfoldable pub where let in" +
	" do elim unfold package : = → λ × | [ ] _ ? * ← ↦ "

type token struct {
	text string
	at   int
}

type line struct{ number, column, from, to int }

// split gives the words and brackets of a text. A dotted name is one word, and the dot that ends
// a binder stands alone.
func split(code string) []token {
	var out []token

	start := -1
	flush := func(end int) {
		if start >= 0 {
			out = append(out, token{text: code[start:end], at: start})
			start = -1
		}
	}

	for index, char := range code {
		switch {
		case !inName(char):
			flush(index)

			if !blank(char) {
				out = append(out, token{text: string(char), at: index})
			}
		case char == '.' && !strings.ContainsFunc(firstRune(code[index+1:]), inName):
			flush(index)

			out = append(out, token{text: ".", at: index})
		case start < 0:
			start = index
		default:
		}
	}

	flush(len(code))

	return out
}

func firstRune(text string) string {
	for at := range text {
		if at > 0 {
			return text[:at]
		}
	}

	return text
}

func blank(char rune) bool { return char == 0 || unicode.IsSpace(char) }

func inName(char rune) bool {
	return !blank(char) && !strings.ContainsRune("(){}⦃⦄;,@\"«»", char)
}

func bracket(text string) int {
	switch text {
	case "(", "{", "⦃", "[":
		return 1
	case ")", "}", "⦄", "]":
		return -1
	default:
		return 0
	}
}

// outside gives the index of the first of the words that stands in no bracket, or -1.
func outside(tokens []token, words ...string) int {
	depth := 0

	for at, one := range tokens {
		if depth == 0 && slices.Contains(words, one.text) {
			return at
		}

		depth += bracket(one.text)
	}

	return -1
}

func among(list, name string) bool {
	return strings.Contains(list, " "+name+" ")
}

func plain(name string) bool {
	first := firstRune(name)

	return !long(name) && !among(reserved, name) && strings.ContainsFunc(first, inName) &&
		!strings.ContainsAny(name, ".")
}

// levels gives the number of tokens that a list of universe levels takes.
func levels(tokens []token) int {
	if len(tokens) == 0 || tokens[0].text != "{" {
		return 0
	}

	for at, one := range tokens {
		switch one.text {
		case "}":
			return at + 1
		case ":", "=", ",", ".":
			return 0
		default:
		}
	}

	return 0
}

func texts(tokens []token) []string {
	out := make([]string, len(tokens))
	for at := range tokens {
		out[at] = tokens[at].text
	}

	return out
}

// place is where a block stands.
type place struct {
	scope string
	// context is a word for the heads of the blocks around, which bind names in it.
	context string
	within  []string
	depth   int
	// open is set where others can reach what stands in the block by its name alone.
	open bool
}

// item is a declaration, with the lines that belong to it.
type item struct {
	kind, short string
	why         string
	lines       []line
	known       []string
	members     map[string]bool
	uses        map[string]bool
	around      place
	// stated counts the lines of the signature.
	stated int
	pub    bool
	// waits is set for a signature until its first equation.
	waits bool
}

type reader struct {
	set  *Set
	mod  *module
	base string
	file string
	raw  string
	code string
	// plain is the text without its comments.
	plain string
}

func (s *Set) file(file, raw string) {
	code, plain := hook.ReadAntt(raw)
	names := s.moduleNames(file)
	mod := &module{
		names: map[string]int{}, pubs: map[string]string{}, globs: nil, words: map[string]bool{},
		hidden: map[string]bool{}, closed: false, opaque: false,
	}

	for _, name := range names {
		if old := s.modules[name]; old != nil {
			mod = old
			mod.closed = true
		}

		s.modules[name] = mod
	}

	read := &reader{
		set: s, mod: mod, base: names[0], file: file, raw: raw, code: code, plain: plain,
	}
	top := place{scope: "", context: "", within: nil, depth: 0, open: true}
	lines := read.lines()

	if slices.ContainsFunc(split(code), tooLong) {
		s.skip(file, "it has a name that is too long")

		return
	}

	// Imported syntax may hold any text, and a tab has no width.
	if strings.Contains(code, "\t") || slices.Contains(strings.Fields(code), "syntax") {
		mod.closed = true

		read.close(read.unread(top, lines, split(code), 0, "imported syntax "))

		return
	}

	read.block(top, lines)
}

// tooLong lets a number pass, which plain keeps from being a name.
func tooLong(one token) bool {
	return long(one.text) && (one.text[0] < '0' || one.text[0] > '9')
}

func long(name string) bool { return utf8.RuneCountInString(name) > maxWord }

// cut ends a head that is too long with a mark.
func cut(head string) string {
	count := 0

	for at := range head {
		if count == maxHead {
			return head[:at] + "…"
		}

		count++
	}

	return head
}

// lines gives the lines that hold code.
func (r *reader) lines() []line {
	var out []line

	number, start := 0, 0

	for text := range strings.Lines(r.code) {
		number++

		// Strings are blank in the code, so only the plain text shows where a line ends.
		kept := strings.TrimRight(r.plain[start:start+len(text)], " \r\n\x00")

		switch body := strings.TrimLeft(text, " "); {
		case strings.TrimFunc(text, blank) != "":
			column, end := len(text)-len(body), start+len(kept)
			out = append(out, line{number: number, column: column, from: start, to: end})
		case strings.TrimFunc(kept, blank) != "" && len(out) > 0:
			out[len(out)-1].number, out[len(out)-1].to = number, start+len(kept)
		default:
		}

		start += len(text)
	}

	return out
}

// part gives how many lines the first declaration of a block takes. A line further right goes on,
// and so does one that starts with a closing bracket.
func (r *reader) part(lines []line) int {
	for at := 1; at < len(lines); at++ {
		one := lines[at]
		if one.column <= lines[0].column &&
			bracket(firstRune(r.code[one.from+one.column:one.to])) >= 0 {
			return at
		}
	}

	return len(lines)
}

func (r *reader) split(lines []line) []token {
	from := lines[0].from

	out := split(r.code[from:lines[len(lines)-1].to])
	for at := range out {
		out[at].at += from
	}

	return out
}

func (r *reader) block(around place, lines []line) {
	var now *item

	for len(lines) > 0 {
		if r.set.room < 0 {
			return
		}

		size := r.part(lines)
		if !r.set.spend(lines[size-1].to-lines[0].from) || r.set.kept > MaxDefs {
			r.set.skip(r.file, "the package has too many definitions")

			return
		}

		now = r.declaration(now, around, lines[:size])
		lines = lines[size:]
	}

	r.close(now)
}

// declaration reads one, which may go on with the item above. These are the shapes it knows:
//
//	use a.b.c as d          from a.b use c, d as e        mod Name
//	mod Name (x : A) where  mutual                        name {levels} : type
//	data Name … where       record Name … where           ruleset Name = (a, b)
//
// and under a signature "unfolding a b" and "name … = …". The marks pub, abbrev and unfoldable may
// stand in front. Everything else is kept as text with a reason.
func (r *reader) declaration(now *item, around place, lines []line) *item {
	words := r.split(lines)
	marks := 0

	for marks < len(words)-1 && among(marking, words[marks].text) {
		marks++
	}

	if marks == 0 && now != nil && r.goesOn(now, lines[0], words) {
		now.lines = append(now.lines, lines...)

		return now
	}

	r.close(now)

	return r.start(around, lines, words, marks)
}

func (r *reader) start(around place, lines []line, words []token, marks int) *item {
	rest := words[marks:]
	first := rest[0].text

	switch {
	case among(" use from ", first):
		r.imports(around, lines, words, marks)
	case lone(rest):
		r.mod.hidden[rest[1].text] = true
		r.head(around, lines, words, marks, rest[1].text)
	case among(" mod mutual ", first):
		return r.inner(around, lines, words, marks)
	case among(" data record ", first):
		return r.types(around, lines, words, marks)
	case plain(first) && signature(rest):
		now := r.begin(around, lines, words, marks)
		now.name(first)
		now.waits = true

		return now
	default:
		r.mod.closed = r.mod.closed || first == "module"

		return r.unread(around, lines, words, marks, "")
	}

	return nil
}

// lone tells whether a line names a file below or a list of lemmas.
func lone(rest []token) bool {
	if len(rest) == 1 || !plain(rest[1].text) {
		return false
	}

	return rest[0].text == wordMod && len(rest) == 2 ||
		rest[0].text == "ruleset" && len(rest) > 3 && rest[2].text == "="
}

func signature(rest []token) bool {
	next := 1 + levels(rest[1:])

	return next < len(rest) && rest[next].text == ":"
}

// goesOn tells whether a declaration belongs to the item above it.
func (r *reader) goesOn(now *item, start line, words []token) bool {
	first, equals := words[0].text, outside(words, "=")

	switch {
	case first == wordUnfold && equals < 0 && now.waits:
		r.mention(now, words)
	case equals > 0 && first == now.short && now.kind != KindInductive && now.kind != KindStructure:
		now.waits = false
		r.equation(now, words, equals)
	case among(reserved, first), signature(words):
		return false
	default:
		now.waits = false
		now.why = r.quote(start, "")
		r.mention(now, words)
	}

	return true
}

func (i *item) name(short string) {
	i.short = short
	i.known = append(i.known, spelled(short)...)
}

// spelled gives the words that a use of a name has, which for an operator are its parts.
func spelled(name string) []string {
	return strings.FieldsFunc(name, func(char rune) bool { return string(char) == hole })
}

func (r *reader) mention(now *item, words []token) {
	for _, one := range words {
		if r.made(one.text) {
			now.uses[rustWord] = true
		}

		for part := range strings.SplitSeq(one.text, ".") {
			if part != "" {
				now.uses[part] = true
			}
		}
	}
}

// made tells whether a name is of the package and made from its Rust source.
func (r *reader) made(name string) bool {
	below, mounted := strings.CutPrefix(absolute(name, r.base), root+".")
	library, path, _ := strings.Cut(below, ".")
	top, _, _ := strings.Cut(path, ".")

	return mounted && r.set.own[library] > 0 && top != specsDir &&
		!strings.HasPrefix(path, "crate."+proofsDir)
}

// equation reads one whose left side binds its undotted names. Such a name is a use only where a
// constructor has it.
func (r *reader) equation(now *item, words []token, equals int) {
	bound := map[string]bool{}
	for _, one := range words[1:equals] {
		bound[one.text] = true
	}

	if bound["."] {
		clear(bound)
	}

	for _, one := range words[1:] {
		if head, rest, _ := strings.Cut(one.text, "."); bound[head] {
			now.uses["?"+head] = true
			one.text = rest
		}

		r.mention(now, []token{one})
	}
}

// quote says what was not understood, for a reader of the page.
func (r *reader) quote(start line, what string) string {
	text := []rune(strings.TrimSpace(r.raw[start.from:start.to]))
	if len(text) > maxQuote {
		text = append(text[:maxQuote], '…')
	}

	return fmt.Sprintf("%s:%d is not understood: %s%s", r.file, start.number, what, string(text))
}

func (r *reader) begin(around place, lines []line, words []token, marks int) *item {
	now := &item{
		around: around, kind: KindDef, short: "", why: "", lines: slices.Clone(lines), known: nil,
		members: map[string]bool{}, uses: map[string]bool{}, waits: false, stated: len(lines),
		pub: slices.Contains(texts(words[:marks]), wordPub),
	}
	r.mention(now, words)

	if slices.Contains(texts(words[:marks]), wordAbbrev) {
		now.kind = KindAbbrev
	}

	return now
}

// unread starts an item that is no definition, for a reason.
func (r *reader) unread(around place, lines []line, words []token, marks int, what string) *item {
	if len(lines) == 0 {
		return nil
	}

	now := r.begin(around, lines, words, marks)
	now.why = r.quote(lines[0], what)
	head := words

	if end := outside(words, ":", "="); end >= 0 {
		head = words[:end]
	}

	for _, one := range head {
		if among(reserved, one.text) {
			continue
		}

		now.known = append(now.known, spelled(one.text)...)
		if words[0].text == wordExample {
			r.set.instances[one.text] = true
		}
	}

	return now
}

// close ends an item and files it under its name.
func (r *reader) close(now *item) {
	if now == nil || len(now.lines) == 0 {
		return
	}

	first, last := now.lines[0], now.lines[len(now.lines)-1]
	if now.waits {
		now.why = r.quote(first, "without a body ")
	} else if now.why == "" && strings.Contains(now.short, hole) {
		now.why = r.quote(first, "an operator ")
	}

	text := now.around.context + squeezed(r.plain[first.from:last.to])

	key, kept := r.add(now, text)
	if !kept {
		return
	}

	now.uses[now.around.context] = true

	if len(now.members) > 0 || now.why != "" {
		now.known = matched(now.known)
	}

	one := r.node(text, now.known, slices.Collect(maps.Keys(now.uses)))
	one.why, one.def, one.pub = now.why, now.short != "", now.pub || now.short == ""
	r.set.keep(key, one)
}

// add gives the key of a declaration. It keeps one that has a name, where the package still has
// room to show it.
func (r *reader) add(now *item, text string) (string, bool) {
	if now.short == "" {
		r.mod.opaque = true

		return digest(r.base, now.around.scope, text), true
	}

	key := r.base + "." + now.around.scope + now.short

	one := r.definition(now, key)
	if !r.set.show(&one) {
		return "", false
	}

	r.names(now, key[len(r.base)+1:], len(r.set.all))
	r.set.all = append(r.set.all, one)

	return key, true
}

func (r *reader) definition(now *item, key string) Def {
	first, last := now.lines[0], now.lines[len(now.lines)-1]

	return Def{
		Name: key, Kind: now.kind, File: r.file, Text: r.raw[first.from:last.to],
		Statement: r.statement(now), Within: now.around.within,
		First: first.number, Last: last.number, Pub: now.around.open && now.pub,
	}
}

// signed gives how many lines come before the first that unfolds or starts an equation.
func (r *reader) signed(lines []line, short string) int {
	for at := 1; at < len(lines); at++ {
		words := texts(r.split(lines[at : at+1]))
		if words[0] == wordUnfold || words[0] == short && slices.Contains(words, "=") {
			return at
		}
	}

	return len(lines)
}

// statement gives the source of a signature, or of a whole type.
func (r *reader) statement(now *item) string {
	lines := now.lines
	if now.kind != KindStructure && now.kind != KindInductive {
		lines = lines[:r.signed(lines[:now.stated], now.short)]
	}

	return r.raw[lines[0].from:lines[len(lines)-1].to]
}

func (r *reader) node(text string, known, uses []string) *node {
	return &node{
		text: text, module: r.base, known: known, uses: uses, why: "", glob: "", brings: "",
		def: false, pub: false,
	}
}

// matched adds each word as a pattern may use it.
func matched(known []string) []string {
	out := slices.Clone(known)
	for _, one := range known {
		out = append(out, "?"+one)
	}

	return out
}

func digest(parts ...string) string {
	return fmt.Sprintf("\x00%x", sha256.Sum256([]byte(strings.Join(parts, "\x00"))))
}

// names lets links find a definition and its members, or keeps them from it.
func (r *reader) names(now *item, name string, index int) {
	first, _, _ := strings.Cut(name, ".")
	give := func(name string, public bool) {
		_, taken := r.mod.names[name]

		switch {
		case taken || now.why != "":
			r.mod.names[name] = unsure
		case public:
			r.mod.names[name] = index
			r.mod.words[first] = true
		default:
			r.mod.names[name] = none
			r.mod.hidden[first] = true
		}
	}

	give(name, now.around.open && now.pub)

	for member, open := range now.members {
		give(name+"."+member, now.around.open && now.pub && open)
	}

	if now.why != "" {
		maps.Copy(r.mod.words, now.uses)
	}
}

// below gives the lines under the word that opens a block, and false where the block starts on
// the line of that word.
func below(lines []line, words []token, open int) ([]line, bool) {
	for len(lines) > 0 && open >= 0 && lines[0].from <= words[open].at {
		lines = lines[1:]
	}

	return lines, open == len(words)-1 ||
		len(lines) > 0 && open >= 0 && words[open+1].at >= lines[0].from
}

// inner reads a named, nameless or mutual block.
func (r *reader) inner(around place, lines []line, words []token, marks int) *item {
	open, name := marks, "_"
	if words[marks].text == wordMod {
		open = outside(words, wordWhere)
		name = words[min(marks+1, len(words)-1)].text
	}

	body, ok := below(lines, words, open)
	if !ok || around.depth >= maxDepth || name != "_" && !plain(name) {
		return r.unread(around, lines, words, marks, "")
	}

	head := texts(words[:open+1])
	inside := around
	inside.depth++

	if name != "_" {
		inside.scope += name + "."
		inside.open = around.open && slices.Contains(head[:marks], wordPub)
		first, _, _ := strings.Cut(inside.scope, ".")
		r.mod.words[first] = true
	}

	text := around.context + strings.Join(head, " ")
	if text != "mutual" {
		inside.context = digest(text)

		inside.within = r.within(around, lines[0], words[:open+1])
		r.head(around, lines, words[:open+1], marks, name, inside.context)
	}

	if len(body) > 0 {
		r.block(inside, body)
	}

	return nil
}

// head keeps a line that is no definition itself but gives a meaning to the known words.
func (r *reader) head(around place, lines []line, words []token, marks int, known ...string) {
	about := r.begin(around, lines, words, marks)
	about.uses[around.context] = true
	text := around.context + strings.Join(texts(words), " ")

	one := r.node(text, matched(known), slices.Collect(maps.Keys(about.uses)))
	one.pub = about.pub
	r.set.keep(digest(r.base, around.scope, text), one)
}

// within adds the head of a block to those around, where it binds parameters.
func (r *reader) within(around place, start line, head []token) []string {
	if !slices.ContainsFunc(head, func(one token) bool { return bracket(one.text) > 0 }) {
		return around.within
	}

	last := head[len(head)-1]
	text := strings.TrimSpace(r.raw[start.from : last.at+len(last.text)])

	return append(slices.Clip(around.within), cut(text))
}

// types reads a "data" or a "record" with its members.
func (r *reader) types(around place, lines []line, words []token, marks int) *item {
	open := outside(words, wordWhere)

	body, apart := below(lines, words, open)
	if open < marks+2 || !plain(words[marks+1].text) || !apart && len(body) > 0 {
		return r.unread(around, lines, words, marks, "")
	}

	now := r.begin(around, lines, words, marks)
	now.kind = KindInductive

	if words[marks].text == wordRecord {
		now.kind = KindStructure
	}

	now.name(words[marks+1].text)

	if !apart && !now.member(words[open+1:]) {
		now.why = r.quote(lines[0], "")
	}

	for len(body) > 0 {
		size := r.part(body)
		if !now.member(r.split(body[:size])) {
			now.why = r.quote(body[0], "")
		}

		body = body[size:]
	}

	return r.afforded(now)
}

// afforded gives a type back where the budget covers its name once for each member.
func (r *reader) afforded(now *item) *item {
	if !r.set.spend(len(now.around.scope+now.short) * len(now.members)) {
		return nil
	}

	return now
}

// member reads "a b : type" of a data type, and "pub a as b : type" of a record.
func (i *item) member(words []token) bool {
	names := texts(words[:max(0, outside(words, ":"))])
	open := i.kind == KindInductive

	if len(names) > 0 && names[0] == wordPub {
		names, open = names[1:], true
	}

	if len(names) == 3 && names[1] == wordAs {
		i.known = append(i.known, names[2])
		names = names[:1]
	}

	for _, name := range names {
		if !plain(name) {
			return false
		}

		i.known = append(i.known, spelled(name)...)
		i.members[name] = open
	}

	return len(names) == 1 || len(names) > 0 && i.kind == KindInductive
}

// imports reads a "use" or a "from" line.
func (r *reader) imports(around place, lines []line, words []token, marks int) {
	all, ok := bring(words[marks:], r.base)
	if !ok {
		r.close(r.unread(around, lines, words, marks, ""))

		return
	}

	front := strings.Join(texts(words[:marks]), " ")

	for _, one := range all {
		if !r.set.spend(len(one.path) + len(one.levels)) {
			return
		}

		text := strings.TrimSpace(front + " " + one.text())
		path := one.path

		// The name of a library is no name of a definition.
		if below, mounted := strings.CutPrefix(path, root+"."); mounted {
			_, path, _ = strings.Cut(below, ".")
		}

		uses := strings.Split(path, ".")

		if r.made(one.path) {
			uses = append(uses, rustWord)
		}

		piece := r.node(text, matched(spelled(one.as)), uses)
		piece.pub = strings.Contains(front, wordPub)

		if one.as == glob {
			piece.known, piece.glob = nil, one.path
			piece.brings = one.path + "." + glob
		} else if one.item {
			piece.brings = one.path
		}

		r.set.keep(digest(r.base, around.scope, text), piece)
		r.pass(one, around.scope == "" && piece.pub)
	}
}

// pass notes what an import gives to those who look into the module.
func (r *reader) pass(one bringing, public bool) {
	old, taken := r.mod.pubs[one.as]

	switch {
	case one.as == glob && public:
		r.mod.globs = append(r.mod.globs, one.path)
	case !public:
		r.mod.hidden[one.as] = true
	case taken && old != one.path:
		r.mod.words[one.as] = true
	default:
		r.mod.pubs[one.as] = one.path
	}
}
