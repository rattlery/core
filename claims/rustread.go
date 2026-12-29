package claims

import (
	"regexp"
	"slices"
	"strings"
)

const (
	// maxNesting is far above what Rattle compiles.
	maxNesting = 1000

	allBrackets = "(){}[]"
	onlyBraces  = "{}"

	wordGhost  = "ghost"
	wordFor    = "for"
	wordFn     = "fn"
	wordTrait  = "trait"
	wordExtern = "extern"
	wordCrate  = "crate"
	wordImpl   = "impl"
	wordAsync  = "async"
	wordConst  = "const"

	kindTotalIf = "total_if"
	kindPanics  = "panics_only_if"
	kindSpec    = "spec"

	markTotal   = "total"
	markPanics  = "never_panics"
	markPartial = "partial"
	markTest    = "test"
	markDerive  = "derive"

	// bareTraits have no methods.
	bareTraits = " Send Sized Sync Unpin "

	rustKeywords = " _ as break continue else ensures false fn if let loop mut pub requires return " +
		"true use while Self abstract async await become box const crate do dyn enum extern final " +
		"for gen ghost impl in macro match mod move override priv ref self static struct super " +
		"trait try type typeof unsafe unsized virtual where yield "

	noEnd   = "a comment, a string or a group here has no end, so nothing after it is claimed"
	deep    = "the brackets here are nested too deep, so nothing after them is claimed"
	twoWays = "a brace here can be read in two ways, so nothing in the function around it is claimed"
	noLevel = "the bound of a level here is not plain, so nothing after it is claimed"
)

var attribute = regexp.MustCompile(`^#\s*(!?)\s*\[\s*(total|never_panics|partial|test)\s*\]$`)

// The tokens further back than the last one.
const (
	second = 2
	third  = 3
	fourth = 4
)

type tokenKind int

const (
	tokenPunct tokenKind = iota
	tokenWord
	tokenRaw
	tokenLiteral
	tokenLifetime
	// tokenBinder is the > of a for<..>.
	tokenBinder
	tokenAntt
	tokenGroup
)

type rustToken struct {
	text string
	kind tokenKind
	at   int
}

func (t rustToken) is(texts ...string) bool {
	return (t.kind == tokenPunct || t.kind == tokenWord) && slices.Contains(texts, t.text)
}

func (t rustToken) ident() bool {
	return t.kind == tokenRaw ||
		t.kind == tokenWord && t.text[0] > '9' && !strings.Contains(rustKeywords, " "+t.text+" ")
}

// ends tells whether an expression can end here, so that a brace after it opens something else.
func (t rustToken) ends() bool {
	if t.kind == tokenPunct {
		return t.is(")", "]", "}", "?", ".")
	}

	if t.kind == tokenWord {
		return t.ident() || t.text[0] <= '9' ||
			t.is("_", "self", "Self", "super", wordCrate, "true", "false", "await")
	}

	return t.kind != tokenLifetime && t.kind != tokenBinder
}

func (t rustToken) clauseWord() bool {
	return t.is("always", "canceled", kindPanics, kindSpec, kindTotalIf)
}

// heading is what stands before an item's own braces.
type heading struct {
	item  string
	marks []string
	// bounds says that a type in it is bound by a trait with methods.
	bounds bool
}

type frame struct {
	heading

	sig   *function
	owner *function
	// args is the function whose arguments these are.
	args   *function
	within string
	// past is the heading that the last brace ended, which goes on after a const argument.
	past   heading
	angle  int
	binder int
	// level is where the braces of a level's bound open.
	level int
	where bool
	// bound holds from the >= of a level's bound to its end.
	bound bool
	// wants holds after the colon of a type bound, up to the first trait with methods.
	wants bool
	// given says that the item around has such a bound.
	given bool
}

// braceKind tells the braces that are no body of the item they stand in.
type braceKind int

const (
	braceBody braceKind = iota
	braceMacro
	// braceOperand stands where only an expression can.
	braceOperand
)

// outermost is the function body that no other is around.
type outermost struct {
	open  int
	level int
	kept  int
}

// marking is the attribute that no other is around.
type marking struct {
	at    int
	level int
}

// reader goes through a Rust file as Rattle does, and keeps in out only the code that is no text
// of AnTT, no macro's argument, no comment and no literal. Every offset stays.
type reader struct {
	text      string
	why       string
	out       []byte
	frames    []frame
	functions []*function
	crate     []rustToken
	// types are those whose derives leave out the crate's mark.
	types  []int
	macros []macro
	calls  []rustToken
	// inner are the macros that a body calls, which write items only if they are foreign.
	inner []rustToken
	// split is what a macro does or a call gives that together may make a call no one wrote.
	split   []rustToken
	defines []rustToken
	braces  map[int]braceKind
	closes  []int
	last    [8]rustToken
	// path is where the last path of names starts, however long it is.
	path  int
	count int
	pos   int
	line  int
	// wraps says that a macro holds what may be a function.
	wraps   bool
	outer   outermost
	marking marking
}

func readRust(text string) *reader {
	read := &reader{
		text:  text,
		out:   []byte(text),
		pos:   0,
		path:  0,
		last:  [8]rustToken{},
		count: 0,
		frames: []frame{
			*newFrame("file", nil),
		},
		outer:     outermost{open: 0, level: 0, kept: 0},
		marking:   marking{at: 0, level: 0},
		calls:     nil,
		inner:     nil,
		split:     nil,
		defines:   nil,
		braces:    map[int]braceKind{},
		functions: nil,
		crate:     nil,
		types:     nil,
		macros:    nil,
		closes:    nil,
		why:       "",
		line:      0,
		wraps:     false,
	}

	for read.pos < len(text) {
		read.next()
	}

	if read.marking.level > 0 {
		read.pos = read.marking.at
		read.stop(noEnd)
	}

	return read
}

func newFrame(within string, owner *function) *frame {
	none := heading{item: "", marks: nil, bounds: false}

	return &frame{
		heading: none, past: none, within: within, sig: nil, owner: owner, angle: 0, binder: 0,
		level: 0, where: false, bound: false, args: nil, wants: false, given: false,
	}
}

func (r *reader) top() *frame { return &r.frames[len(r.frames)-1] }

// back gives the token that many before the next one.
func (r *reader) back(count int) rustToken {
	return r.last[(r.count-count+len(r.last))%len(r.last)]
}

func (r *reader) push(kind tokenKind, text string, start int) {
	named := kind == tokenWord || kind == tokenRaw
	if before := r.back(second).kind; named &&
		(!r.back(1).is("::") || before != tokenWord && before != tokenRaw) {
		r.path = start
	}

	r.last[r.count%len(r.last)] = rustToken{kind: kind, text: text, at: start}
	r.count++
}

func (r *reader) hide(from, end int) { blankRange(r.out, from, end) }

func (r *reader) doubt(why string) {
	if r.why == "" {
		r.why, r.line = why, 1+strings.Count(r.text[:r.pos], "\n")
	}
}

func (r *reader) stop(why string) {
	r.doubt(why)
	r.hide(r.pos, len(r.text))
	r.pos = len(r.text)
}

func (r *reader) next() {
	char := r.text[r.pos]

	switch {
	case rustSpace(char):
		r.pos++
	case char == '/' && rustComment(r.text[r.pos:]) > 0:
		r.comment()
	case r.top().bound && !r.levelGoesOn(char):
		r.stop(noLevel)
	case isWord(char):
		r.word()
	case char == '"' || char == '\'':
		size, hidden := rustQuoted(r.text[r.pos:])
		r.quoted(size, hidden)
	default:
		r.punct()
	}
}

func (r *reader) comment() {
	end := r.pos + rustComment(r.text[r.pos:])
	if end == len(r.text) && r.text[r.pos+1] == '*' && !strings.HasSuffix(r.text, "*/") {
		r.doubt(noEnd)
	}

	r.hide(r.pos, end)
	r.pos = end
}

func (r *reader) quoted(size int, hidden bool) {
	kind := tokenLiteral

	switch {
	case hidden:
		if r.pos+size == len(r.text) {
			r.doubt(noEnd)
		}

		r.hide(r.pos, r.pos+size)
	case size > 1:
		kind = tokenLifetime
	default:
		kind = tokenPunct
	}

	r.push(kind, "", r.pos)
	r.pos += size
}

func (r *reader) word() {
	rest := r.text[r.pos:]
	if size := rustPrefixed(rest); size > 0 {
		r.quoted(size, true)

		return
	}

	kind, skip := tokenWord, 0
	if strings.HasPrefix(rest, "r#") && isWord(byteAt(rest, len("r#"))) {
		kind, skip = tokenRaw, len("r#")
	}

	size := skip + wordLength(rest[skip:])
	now := rustToken{text: rest[skip:size], kind: kind, at: r.pos}

	if r.marking.level == 0 {
		now = r.header(now)
		r.named(now)
		r.wanted(now)
	}

	r.push(now.kind, now.text, now.at)
	r.pos += size
}

// header reads the words of a where clause. A name in it may be spelled like a clause's word.
func (r *reader) header(now rustToken) rustToken {
	top := r.top()

	switch {
	case now.is("where"):
		top.where = true
		if top.sig == nil {
			top.angle, top.binder = 0, 0
		}
	case top.bound:
		now.kind = tokenRaw
	case now.ident() && r.back(1).is("logic") && !r.typed(second):
		top.where, now.kind = true, tokenRaw
	default:
	}

	return now
}

// levelGoesOn reads a level as Rattle takes it: names, numbers, sums, calls and blocks.
func (r *reader) levelGoesOn(char byte) bool {
	top := r.top()

	switch {
	case strings.IndexByte(",;=)]}", char) >= 0, r.back(1).ends() && (char == '{' || isWord(char)):
		top.bound = false

		return true
	case isWord(char):
		word := r.text[r.pos : r.pos+wordLength(r.text[r.pos:])]

		return !strings.Contains(rustKeywords, " "+word+" ")
	default:
		return strings.IndexByte("+({", char) >= 0
	}
}

// named keeps what a word starts or names.
func (r *reader) named(now rustToken) {
	top, prev := r.top(), r.back(1)

	switch {
	case prev.is(wordFn) && now.ident():
		top.sig = r.function(now)
		top.marks = nil
		r.functions = append(r.functions, top.sig)
	case prev.is("struct", "enum", "union") && now.ident():
		if slices.Contains(top.marks, markPartial) {
			r.types = append(r.types, now.at)
		}

		r.derivesFor(now)
	case top.sig == nil && top.item == "" && now.is(wordTrait, wordExtern, wordImpl, "mod"):
		top.item = now.text
	default:
	}
}

func (r *reader) function(name rustToken) *function {
	top := r.top()
	partial := slices.Contains(top.marks, markPartial)

	return &function{
		name:     name.text,
		at:       name.at,
		marks:    top.marks,
		clauses:  nil,
		within:   top.within,
		body:     false,
		partial:  partial,
		test:     slices.Contains(top.marks, markTest),
		mayRun:   false,
		mayPanic: false,
		spec:     false,
		async: r.back(second).is(wordAsync) ||
			r.back(second).is("unsafe") && r.back(third).is(wordAsync),
		bounded:   top.given,
		processor: "",
	}
}

// wanted keeps that a type has to implement a trait with methods.
func (r *reader) wanted(now rustToken) {
	top := r.top()

	switch {
	case now.is(wordImpl):
		top.wants = top.args != nil
	case !top.wants:
	case now.clauseWord(), now.is(kindRequires, kindEnsures, wordGhost):
		top.wants = false
	case strings.Contains(bareTraits, " "+now.text+" "):
	case now.ident(), now.is(wordFor, wordCrate, "self", "super"):
		top.wants = false

		switch {
		case top.args != nil:
			top.args.bounded = true
		case top.sig != nil:
			top.sig.bounded = true
		default:
			top.bounds = true
		}
	default:
	}
}

// boundColon tells whether the colon that comes next starts the bound of a type.
func (r *reader) boundColon() bool {
	top, prev, before := r.top(), r.back(1), r.back(second)

	switch {
	case r.marking.level > 0, top.args != nil, prev.kind == tokenLifetime, before.is(wordGhost),
		before.is(wordConst) && !top.where:
		return false
	case top.sig != nil, top.where:
		return true
	default:
		return (top.item == wordImpl || top.item == wordTrait) && prev.ident() &&
			!before.is(wordTrait)
	}
}

// arguments gives the function whose arguments the bracket that comes next is among.
func (r *reader) arguments() *function {
	top, prev := r.top(), r.back(1)

	switch {
	case top.sig == nil:
		return top.args
	case top.angle == 0 && !top.where && (prev.at == top.sig.at || prev.is(">", ">>")):
		return top.sig
	default:
		return nil
	}
}

func (r *reader) punct() {
	text := r.sign()

	if slices.Contains([]string{",", "=", ";", ">", ">>", "{"}, text) {
		r.top().wants = false
	}

	switch text {
	case "(", "[", "{":
		r.open(text)

		return
	case ")", "]", "}":
		r.shut(text)
	case ";":
		r.top().sig = nil
		r.top().where = false
		r.push(tokenPunct, text, r.pos)
		r.boundary()
	case "<", ">", ">>":
		r.angle(text)
	default:
		r.bind(text)
		r.rejoin(text)
		r.push(tokenPunct, text, r.pos)
	}

	r.pos += len(text)
}

// sign gives the punctuation that comes next. A >= that closes a generic is two signs.
func (r *reader) sign() string {
	for _, pair := range []string{">=", "->", "=>", "::", "&&", "||", ">>"} {
		if strings.HasPrefix(r.text[r.pos:], pair) && (pair != ">=" || r.top().angle == 0) {
			return pair
		}
	}

	return r.text[r.pos : r.pos+1]
}

// bind starts the bound of a level, which only a heading has.
func (r *reader) bind(text string) {
	top := r.top()
	if text == ">=" && r.marking.level == 0 && r.back(1).ident() && (top.sig != nil || top.where) {
		top.bound = true
	}

	if text == ":" && r.boundColon() {
		top.wants = true
	}
}

// rejoin goes on with an item after a const argument in braces.
func (r *reader) rejoin(text string) {
	if top := r.top(); r.back(1).is("}") && slices.Contains([]string{",", ">", ">>"}, text) {
		top.heading = top.past
	}
}

func (r *reader) angle(text string) {
	r.rejoin(text)

	top, kind := r.top(), tokenPunct

	switch {
	case top.sig == nil && !top.where:
	case text == "<":
		top.angle++

		if r.back(1).is(wordFor) {
			top.binder = top.angle
		}
	default:
		if top.binder == top.angle && top.angle > 0 {
			kind, top.binder = tokenBinder, 0
		}

		top.angle = max(top.angle-len(text), 0)
	}

	r.push(kind, text, r.pos)
}

func (r *reader) boundary() {
	top := r.top()
	if top.sig == nil {
		top.past, top.heading = top.heading, heading{item: "", marks: nil, bounds: false}
	}
}

// ended ends an item with the braces of a macro, unless they stand in the heading of one.
func (r *reader) ended() {
	if r.top().item == "" {
		r.boundary()
	}
}

func (r *reader) shut(text string) {
	level := r.top().level
	if len(r.frames) > 1 {
		r.frames = r.frames[:len(r.frames)-1]
	}

	if len(r.frames) <= r.outer.level {
		r.outer = outermost{open: 0, level: 0, kept: 0}
	}

	if len(r.frames) <= r.marking.level {
		r.marked()

		return
	}

	if level > 0 {
		r.hide(level, r.pos+1)
		r.push(tokenGroup, "", level)

		return
	}

	r.push(tokenPunct, text, r.pos)

	if text == "}" {
		r.boundary()
	}
}

func (r *reader) open(text string) {
	if text == "{" {
		if kind := r.braceHere(); kind != braceBody {
			r.braces[r.pos] = kind
		}
	}

	switch {
	case text == "[" && r.afterHash():
		r.attribute()
	case text == "{" && r.afterProve():
		r.prove()
	case r.afterMacro():
		r.macro(text)
	case text == "{":
		r.brace()
	default:
		into := newFrame("", r.top().owner)
		into.args = r.arguments()
		r.enter(into, text)
	}
}

func (r *reader) braceHere() braceKind {
	switch prev := r.back(1); {
	case r.afterMacro():
		return braceMacro
	case prev.ends(), prev.is("else"):
		return braceBody
	default:
		return braceOperand
	}
}

func (r *reader) afterHash() bool {
	return r.back(1).is("#") || r.back(1).is("!") && r.back(second).is("#")
}

func (r *reader) afterProve() bool {
	return r.back(1).is("!") && r.back(second).is("prove") && !r.back(third).is("::")
}

func (r *reader) afterMacro() bool {
	return r.back(1).is("!") && r.back(second).ident() ||
		r.back(1).ident() && r.back(second).is("!") && r.back(third).ident()
}

func (r *reader) enter(into *frame, text string) {
	if len(r.frames) > maxNesting {
		r.stop(deep)

		return
	}

	r.frames = append(r.frames, *into)
	r.push(tokenPunct, text, r.pos)
	r.pos++
}
