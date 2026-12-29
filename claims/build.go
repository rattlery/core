package claims

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

type lexeme struct {
	text   string
	line   int
	quoted bool
	// opaque is a string that Bazel reads differently from how it is written.
	opaque bool
	// head starts a statement.
	head bool
	// respelt is a string with escapes that are read.
	respelt bool
}

type scanned struct {
	text   string
	words  []lexeme
	at     int
	line   int
	depth  int
	mark   int
	broken int
}

func (s *scanned) emit(word lexeme) {
	word.line = s.line
	word.head = s.depth == 0 && s.mark == s.at-len(word.text) && !closes(word.text)
	s.words = append(s.words, word)
}

func closes(text string) bool { return text == ")" || text == "]" || text == "}" }

func opens(text string) bool { return text == "(" || text == "[" || text == "{" }

// tokens gives the words of a text, and the line of a string that does not end, or 0.
func tokens(text string) *scanned {
	scan := &scanned{text: text, words: nil, at: 0, line: 1, depth: 0, mark: 0, broken: 0}

	for scan.at < len(text) {
		if !scan.step() {
			scan.broken = scan.line

			break
		}
	}

	return scan
}

func (s *scanned) step() bool {
	switch char := s.text[s.at]; {
	case strings.IndexByte(" \t\r\n", char) >= 0:
		s.space(char)
	case char == '#':
		for s.at < len(s.text) && s.text[s.at] != '\n' && s.text[s.at] != '\r' {
			s.at++
		}
	case char == '"' || char == '\'':
		return s.quoted("")
	case wordByte(char):
		return s.word()
	default:
		s.punct()
	}

	return true
}

func (s *scanned) space(char byte) {
	s.at++

	if char == '\n' || char == '\r' {
		s.mark = s.at
	}

	if char == '\n' {
		s.line++
	}
}

func (s *scanned) word() bool {
	start := s.at
	for s.at < len(s.text) && wordByte(s.text[s.at]) {
		s.at++
	}

	text := s.text[start:s.at]
	prefix := text == "r" || text == "b"

	if prefix && s.at < len(s.text) && (s.text[s.at] == '"' || s.text[s.at] == '\'') {
		return s.quoted(text)
	}

	s.emit(lexeme{text: text, line: 0, quoted: false, opaque: false, head: false, respelt: false})

	return true
}

func (s *scanned) punct() {
	size := 1

	for _, pair := range []string{"<<", ">>", "//", "**", "==", "!=", "<=", ">=", "+=", "-="} {
		if strings.HasPrefix(s.text[s.at:], pair) {
			size = len(pair)
		}
	}

	text := s.text[s.at : s.at+size]
	if closes(text) {
		s.depth--
	}

	s.at += size
	s.emit(lexeme{text: text, line: 0, quoted: false, opaque: false, head: false, respelt: false})

	if opens(text) {
		s.depth++
	}
}

func (s *scanned) quoted(prefix string) bool {
	mark := s.text[s.at : s.at+1]
	if triple := mark + mark + mark; strings.HasPrefix(s.text[s.at:], triple) {
		mark = triple
	}

	end := stringEnd(s.text[s.at+len(mark):], mark)
	if !end.found {
		return false
	}

	body := s.text[s.at+len(mark) : s.at+len(mark)+end.length]

	text, opaque, respelt := body, prefix != "" || len(mark) > 1, false
	if end.escaped && !opaque {
		read, ok := unescaped(body)
		text, opaque, respelt = read, !ok, ok
	}

	s.words = append(s.words, lexeme{
		text: text, line: s.line, quoted: true, opaque: opaque,
		head: s.depth == 0 && s.mark == s.at, respelt: respelt,
	})
	s.at += len(body) + len(mark) + len(mark)
	s.line += strings.Count(body, "\n")

	return true
}

type stringBody struct {
	length  int
	escaped bool
	found   bool
}

// stringEnd finds the mark that closes a string.
func stringEnd(text, mark string) stringBody {
	escaped := false

	for pos := 0; pos < len(text); pos++ {
		switch {
		case strings.HasPrefix(text[pos:], mark):
			return stringBody{length: pos, escaped: escaped, found: true}
		case text[pos] == '\\':
			escaped = true

			if strings.HasPrefix(text[pos+1:], "\r\n") {
				pos++
			}

			pos++
		case len(mark) == 1 && (text[pos] == '\n' || text[pos] == '\r'):
			return stringBody{length: 0, escaped: false, found: false}
		default:
		}
	}

	return stringBody{length: 0, escaped: false, found: false}
}

const (
	kindDict kind = iota + kindNamed + 1
	// kindOther is a value that is read and that no attribute takes.
	kindOther
)

// expression reads one Starlark expression that can do nothing but give a value.
type expression struct {
	// spent counts what the whole file has joined and copied, which can grow without end.
	spent *int
	vars  map[string]value
	// follow maps a loaded name to its module, and followed keeps the words that use one as the
	// processor of a Rattle rule.
	follow   map[string]string
	followed map[*lexeme]bool
	words    []lexeme
	at       int
	depth    int
	// positional counts the arguments of a call that are given without a name.
	positional int
	failed     bool
	opaque     bool
}

func (e *expression) peek() string {
	if e.at >= len(e.words) || e.words[e.at].quoted {
		return ""
	}

	return e.words[e.at].text
}

func (e *expression) is(want string) bool {
	if e.peek() != want {
		return false
	}

	e.at++

	return true
}

func (e *expression) fail() value {
	e.failed = true
	e.at = len(e.words)

	return value{str: "", list: nil, kind: kindOther, respelt: false}
}

const (
	orBinding = iota + 1
	shiftBinding
	sumBinding
	productBinding
)

// binding is how tightly an operator holds its operands, or 0 for what is not one.
func binding(operator string) int {
	return map[string]int{
		"|": orBinding, "<<": shiftBinding, ">>": shiftBinding, "+": sumBinding, "-": sumBinding,
		"*": productBinding, "//": productBinding, "%": productBinding,
	}[operator]
}

func (e *expression) read(above int) value {
	left := e.primary()

	for {
		operator := e.peek()

		power := binding(operator)
		if power <= above {
			return left
		}

		e.at++

		left = e.join(left, operator, e.read(power))
	}
}

// maxSpent is far above what a BUILD file that names each source needs.
const maxSpent = 1 << 24

func (e *expression) spend(got value) bool {
	const header = 16

	*e.spent += len(got.str) + header*len(got.list)

	// The text of the items costs too, since what takes the list reads each of them again.
	if *e.spent <= maxSpent {
		for _, item := range got.list {
			*e.spent += len(item)
		}
	}

	return *e.spent <= maxSpent
}

func (e *expression) join(left value, operator string, right value) value {
	if left.kind == kindInt && right.kind == kindInt {
		return e.sum(left, operator, right)
	}

	if operator != "+" || left.kind != right.kind || !e.spend(left) || !e.spend(right) {
		return e.fail()
	}

	if left.kind == kindString {
		return value{
			str: left.str + right.str, list: nil, kind: kindString,
			respelt: left.respelt || right.respelt,
		}
	}

	if left.kind == kindList {
		return joinLists(left, right)
	}

	return e.fail()
}

func joinLists(left, right value) value {
	out := value{
		str:     "",
		list:    slices.Concat(left.list, right.list),
		kind:    kindList,
		respelt: false,
	}
	if left.str != "" || right.str != "" {
		out.str = mixed
	}

	if left.str == starred || right.str == starred {
		out.str = starred
	}

	return out
}

const (
	mixed = "mixed"
	// A starred list holds a "*" that no glob reads.
	starred = "starred"
	// Numbers above this are no setting of a build, and below it no operation overflows.
	maxNumber = 1 << 31
	wordBits  = 32
)

func (e *expression) sum(left value, operator string, right value) value {
	first, errFirst := strconv.ParseInt(left.str, 10, 32)
	second, errSecond := strconv.ParseInt(right.str, 10, 32)

	operate, known := map[string]func(a, b int64) int64{
		"+":  func(a, b int64) int64 { return a + b },
		"-":  func(a, b int64) int64 { return a - b },
		"*":  func(a, b int64) int64 { return a * b },
		"<<": func(a, b int64) int64 { return a << min(uint64(max(b, 0)), wordBits) },
	}[operator]
	if errFirst != nil || errSecond != nil || !known {
		return e.fail()
	}

	out := operate(first, second)
	if out >= maxNumber || out <= -maxNumber {
		return e.fail()
	}

	return value{str: strconv.FormatInt(out, 10), list: nil, kind: kindInt, respelt: false}
}

func (e *expression) primary() value {
	e.depth++
	defer func() { e.depth-- }()

	if e.at >= len(e.words) || e.depth > maxNesting {
		return e.fail()
	}

	word := e.words[e.at]
	e.at++

	switch {
	case word.quoted:
		e.opaque = e.opaque || word.opaque

		return value{str: word.text, list: nil, kind: kindString, respelt: word.respelt}
	case word.text == "[":
		return e.list()
	case word.text == "{":
		return e.dict()
	case word.text == "(":
		return e.brackets()
	case startsWord(word.text):
		return e.named(word.text)
	default:
		return e.fail()
	}
}

// brackets reads what stands between "(" and ")". One string alone is that string, and anything
// else is a value that no attribute takes.
func (e *expression) brackets() value {
	items := e.items(")")
	if len(items) == 1 && items[0].kind == kindString && !isSign(e.words[e.at-2], ",") {
		out := items[0]
		out.respelt = true

		return out
	}

	return value{str: "", list: nil, kind: kindOther, respelt: false}
}

func startsWord(text string) bool { return text != "" && wordByte(text[0]) }

func (e *expression) items(end string) []value {
	var out []value

	for !e.failed && !e.is(end) {
		out = append(out, e.read(0))

		if !e.is(",") {
			if !e.is(end) {
				e.fail()
			}

			break
		}
	}

	return out
}

func (e *expression) list() value {
	out := value{str: "", list: []string{}, kind: kindList, respelt: false}

	for _, item := range e.items("]") {
		if item.kind != kindString {
			return value{str: "", list: nil, kind: kindOther, respelt: false}
		}

		out.list = append(out.list, item.str)
		if strings.Contains(item.str, "*") {
			out.str = starred
		}
	}

	return out
}

func (e *expression) dict() value {
	out := value{str: "", list: nil, kind: kindDict, respelt: false}

	for !e.failed && !e.is("}") {
		key := e.read(0)
		if !e.is(":") {
			return e.fail()
		}

		item := e.read(0)
		if key.kind != kindString || item.kind != kindString {
			out.kind = kindOther
		}

		out.list = append(out.list, key.str+"\x00"+item.str)

		if !e.is(",") {
			if !e.is("}") {
				return e.fail()
			}

			break
		}
	}

	// Sorted, so that equal dictionaries compare equal.
	slices.Sort(out.list)

	return out
}

func (e *expression) named(word string) value {
	switch {
	case word == pyTrue || word == pyFalse:
		return value{str: word, list: nil, kind: kindBool, respelt: false}
	case word == pyNone:
		return value{str: "", list: nil, kind: kindOther, respelt: false}
	case strings.Trim(word, "0123456789") == "":
		return value{str: word, list: nil, kind: kindInt, respelt: false}
	case e.peek() == "(":
		return e.called(word)
	}

	known, ok := e.vars[word]
	if !ok || !e.spend(known) {
		return e.fail()
	}

	return known
}

// called reads the calls that declare nothing.
func (e *expression) called(word string) value {
	e.at++

	switch word {
	case globbed:
		return e.glob()
	case selectCall, labelCall:
		e.items(")")

		return value{str: "", list: nil, kind: kindOther, respelt: false}
	default:
		return e.fail()
	}
}

const (
	selectCall = "select"
	labelCall  = "Label"
)

func (e *expression) glob() value {
	out := value{str: globbed, list: nil, kind: kindList, respelt: false}

	for index := 0; !e.failed && !e.is(")"); index++ {
		key := e.keyword()
		got := e.read(0)

		switch {
		case key == wordInclude || key == "" && index == 0:
			out.list = got.list
		case key != "allow_empty":
			out.str = mixed
		default:
		}

		if !e.is(",") {
			if !e.is(")") {
				e.fail()
			}

			break
		}
	}

	return out
}

// keyword takes the name of a keyword argument, or nothing for a positional one.
func (e *expression) keyword() string {
	if e.at+1 >= len(e.words) || e.words[e.at+1].quoted || e.words[e.at+1].text != "=" {
		return ""
	}

	word := e.words[e.at]
	if word.quoted || word.text == "" || !wordByte(word.text[0]) {
		return ""
	}

	e.at += 2

	return word.text
}

// parsed is what one BUILD file declares.
type parsed struct {
	dir     string
	vars    map[string]value
	builtin map[string]bool
	why     string
	calls   []call
	// names are what each rattle_library gives as name.
	names   []string
	aliases []alias
	// loads maps a loaded word to its module.
	loads map[string]string
	// bound counts the loads of each name, and follow and followed are those of expression.
	bound    map[string]int
	follow   map[string]string
	followed map[*lexeme]bool
	// matchers tells of each native config_setting whether only a --define can meet it.
	matchers map[string]bool
	uses     []use
	line     int
	// hidden is the line where a library may be declared under a name that cannot be read.
	hidden int
	spent  int
}

func (p *parsed) doubtf(line int, format string, args ...any) {
	if p.why == "" {
		p.why, p.line = fmt.Sprintf(format, args...), line
	}
}

func plainRules() map[string]bool {
	out := map[string]bool{}
	for _, name := range []string{
		"alias", "cc_binary", "cc_import", "cc_library", "cc_test", "config_setting",
		"exports_files", "filegroup", "genrule", "licenses", "package_group", "py_binary",
		"py_library", "py_test", "sh_binary", "sh_library", "sh_test", "test_suite",
	} {
		out[name] = true
	}

	return out
}

func reserved(name string) bool {
	return slices.Contains(
		[]string{
			pyTrue,
			pyFalse,
			pyNone,
			libraryRule,
			testRule,
			binaryRule,
			globbed,
			selectCall,
			packageRule,
			labelCall,
		},
		name,
	)
}

const pyNone = "None"

// loneReturn gives the line of the first carriage return that no line feed follows, or 0. Bazel
// does not end a line or a comment there.
func loneReturn(text string) int {
	for at := range len(text) {
		if text[at] == '\r' && !strings.HasPrefix(text[at+1:], "\n") {
			return 1 + strings.Count(text[:at], "\n")
		}
	}

	return 0
}

// parseBuild reads the BUILD file of the folder dir.
func parseBuild(dir, text string) parsed {
	out := parsed{
		dir:      dir,
		vars:     map[string]value{},
		builtin:  plainRules(),
		why:      "",
		calls:    nil,
		names:    nil,
		aliases:  nil,
		loads:    map[string]string{},
		uses:     nil,
		bound:    map[string]int{},
		follow:   map[string]string{},
		followed: map[*lexeme]bool{},
		matchers: map[string]bool{},
		line:     0,
		hidden:   0,
		spent:    0,
	}

	if line := loneReturn(text); line > 0 {
		out.doubtf(line, "it has a carriage return without a line feed")
	}

	scan := tokens(text)
	if scan.broken > 0 {
		out.doubtf(scan.broken, "a string does not end")

		if strings.Contains(text, libraryRule) {
			out.hide(scan.broken)
		}
	}

	words := scan.words

	for start := 0; start < len(words); {
		end := start + 1
		for end < len(words) && !words[end].head {
			end++
		}

		out.statement(words[start:end])
		out.sight(words[start:end])
		start = end
	}

	out.onlyAsProcessor(words)

	if out.why != "" {
		for idx := range out.calls {
			out.calls[idx].flaw, out.calls[idx].line = out.why, out.line
		}
	}

	return out
}

// secondSign is what follows the first word of a statement, when that is not a string.
func secondSign(words []lexeme) string {
	if len(words) > 1 && !words[1].quoted {
		return words[1].text
	}

	return ""
}

func (p *parsed) statement(words []lexeme) {
	head, second := words[0], secondSign(words)
	switch {
	case head.quoted && len(words) == 1:
	case head.quoted || head.text == "" || !wordByte(head.text[0]):
		p.notCall(words)
	case second == "=":
		p.assign(head, words[2:])
	case second != "(":
		p.forget(words)
		p.doubtf(head.line, "it has a statement that begins with %s", quoted(head.text, quotedWord))
	case head.text == loadStatement:
		p.load(head.line, words[2:])
	default:
		p.call(head, words[2:])
	}
}

// notCall takes a statement that is no call, such as a comprehension.
func (p *parsed) notCall(words []lexeme) {
	why := "it has a statement that is not a call"

	if isSign(words[0], "[") {
		if p.comprehension(words) {
			return
		}

		why = "it has a comprehension that is more than rattle_binary or rattle_test calls " +
			"over a list of strings (write the targets out)"
	}

	p.forget(words)
	p.doubtf(words[0].line, "%s", why)
}

// binaryList is the shape of [rule(...) for name in list], for rattle_binary or rattle_test.
type binaryList struct {
	name string
	call []lexeme
	list []lexeme
}

func binaries(words []lexeme) (binaryList, bool) {
	// Where the "(" of the call stands, and how many words lead from its ")" to the list.
	const open, toList = 2, 4

	end := closing(words, open)
	list, last := end+toList, len(words)-1

	shape := list < last && (isSign(words[1], binaryRule) || isSign(words[1], testRule)) &&
		isSign(words[open], "(") &&
		isSign(words[end+1], "for") && isSign(words[list-1], "in") && isSign(words[last], "]")
	if !shape {
		return binaryList{name: "", call: nil, list: nil}, false
	}

	name := words[list-open]

	return binaryList{call: words[1 : end+1], list: words[list:last], name: name.text},
		!name.quoted && startsWord(name.text) && !reserved(name.text)
}

// comprehension reads rattle_binary or rattle_test calls over a list of strings as written out.
// Neither declares a library or is depended on, so this shows every target that Bazel would get.
func (p *parsed) comprehension(words []lexeme) bool {
	shape, ok := binaries(words)
	if !ok {
		return false
	}

	expr := &expression{
		vars:       p.vars,
		words:      shape.list,
		at:         0,
		positional: 0,
		failed:     false,
		opaque:     false,
		depth:      0,
		spent:      &p.spent,
		follow:     nil,
		followed:   nil,
	}
	got := expr.read(0)
	whole := !expr.failed && !expr.opaque && expr.at == len(shape.list)

	p.spent += len(got.list) * p.weight(shape.call)
	if !whole || got.kind != kindList || got.str != "" || p.spent > maxSpent {
		return false
	}

	p.repeat(shape, got.list)

	return true
}

// weight is what one reading of a call costs: its words and all the text they stand for.
func (p *parsed) weight(call []lexeme) int {
	const wordCost = 16

	out := 0

	for _, word := range call {
		out += wordCost + len(word.text)

		if word.quoted {
			continue
		}

		known := p.vars[word.text]
		out += len(known.str)

		for _, item := range known.list {
			out += wordCost + len(item)
		}
	}

	return out
}

// repeat reads the call once for each item, which the name stands for only there.
func (p *parsed) repeat(shape binaryList, items []string) {
	outer, shadows := p.vars[shape.name]

	for _, item := range items {
		p.vars[shape.name] = value{str: item, list: nil, kind: kindString, respelt: false}
		p.call(shape.call[0], shape.call[2:])
	}

	delete(p.vars, shape.name)

	if shadows {
		p.vars[shape.name] = outer
	}
}

// closing gives where the bracket at an index closes, or the number of words.
func closing(words []lexeme, from int) int {
	depth := 0

	for index := from; index < len(words); index++ {
		switch {
		case words[index].quoted:
		case opens(words[index].text):
			depth++
		case closes(words[index].text):
			depth--
			if depth == 0 {
				return index
			}
		default:
		}
	}

	return len(words)
}

// forget drops the variables that a statement which cannot be read may change.
func (p *parsed) forget(words []lexeme) {
	for _, word := range words {
		if !word.quoted {
			delete(p.vars, word.text)
		}
	}
}

func (p *parsed) assign(head lexeme, words []lexeme) {
	expr := &expression{
		vars:       p.vars,
		words:      words,
		at:         0,
		positional: 0,
		failed:     false,
		opaque:     false,
		depth:      0,
		spent:      &p.spent,
		follow:     nil,
		followed:   nil,
	}
	got := expr.read(0)

	if reserved(head.text) || expr.failed || expr.opaque || expr.at < len(words) {
		p.forget([]lexeme{head})
		p.doubtf(head.line, "it sets %s to more than a plain value", quoted(head.text, quotedWord))

		return
	}

	delete(p.builtin, head.text)
	p.vars[head.text] = got
}

// unreadLoad takes a load that may bring in rattle_library under any name.
func (p *parsed) unreadLoad(line int) {
	p.doubtf(line, "it has a load that cannot be read")
	p.hide(line)
}

func (p *parsed) load(line int, words []lexeme) {
	expr := &expression{
		vars: nil, words: words, at: 0, positional: 0, failed: false, opaque: false, depth: 0,
		spent: &p.spent, follow: nil, followed: nil,
	}
	if len(words) == 0 || !words[0].quoted {
		p.unreadLoad(line)

		return
	}

	module := words[0]
	expr.at = 1

	for expr.is(",") && !expr.is(")") {
		alias := expr.keyword()
		if expr.at >= len(words) || !words[expr.at].quoted || words[expr.at].opaque {
			p.unreadLoad(line)

			return
		}

		symbol := words[expr.at].text
		expr.at++

		if alias == "" {
			alias = symbol
		}

		p.bind(line, module, alias, symbol)
	}

	expr.is(")")

	if expr.at != len(words) {
		p.unreadLoad(line)
	}
}

func (p *parsed) bind(line int, module lexeme, alias, symbol string) {
	rattle := !module.opaque && module.text == rulesFile && alias == symbol

	if reserved(alias) && !rattle {
		p.doubtf(
			line, "it loads %s from %s",
			quoted(alias, quotedWord), quoted(module.text, quotedPath),
		)
	}

	neighbour := offered(module, alias, symbol)
	if external(module.text) && !neighbour {
		p.doubtf(
			line, "it loads from %s, which the checker does not have (move what needs that "+
				"to a BUILD file in another folder)",
			quoted(module.text, quotedPath),
		)
	}

	p.followsLoad(module, alias, symbol)

	p.loads[alias] = module.text
	if symbol == libraryRule && !rattle {
		p.loads[alias] = renamedRule
	}

	p.builtin[alias] = neighbour
	delete(p.vars, alias)
}

// argument reads the value of one argument. Only a Rattle rule has a follow map.
func (e *expression) argument(key string) value {
	if key == attrProcessor && e.follow != nil {
		if got, ok := e.processorValue(); ok {
			return got
		}
	}

	return e.read(0)
}

// arguments reads the arguments of a call.
func (e *expression) arguments() map[string]value {
	args := map[string]value{}

	for !e.failed && !e.is(")") {
		key := e.keyword()
		if _, twice := args[key]; twice && key != "" {
			e.fail()

			break
		}

		if key == "" {
			e.positional++
		}

		args[key] = e.argument(key)

		if !e.is(",") {
			if !e.is(")") {
				e.fail()
			}

			break
		}
	}

	return args
}

func rattleRule(name string) bool {
	return name == libraryRule || name == testRule || name == binaryRule
}

func (p *parsed) call(head lexeme, words []lexeme) {
	expr := &expression{
		vars:       p.vars,
		words:      words,
		at:         0,
		positional: 0,
		failed:     false,
		opaque:     false,
		depth:      0,
		spent:      &p.spent,
		follow:     nil,
		followed:   nil,
	}
	if rattleRule(head.text) {
		expr.follow, expr.followed = p.follow, p.followed
	}

	args := expr.arguments()

	if expr.failed || expr.at < len(words) {
		p.doubtf(
			head.line,
			"the call of %s holds more than plain values",
			quoted(head.text, quotedWord),
		)

		return
	}

	p.match(head, args, expr.positional)

	switch {
	case head.text == packageRule:
		p.settings(head, args, expr.positional)
	case rattleRule(head.text) && expr.positional == 0:
		p.declare(head, args, expr)
	case p.builtin[head.text]:
		p.outputs(head, args)
	default:
		p.doubtf(
			head.line, "it calls %s, which can declare targets and files that it does not show",
			quoted(head.text, quotedWord),
		)
	}
}

// match keeps what a native config_setting is met by.
func (p *parsed) match(head lexeme, args map[string]value, positional int) {
	if head.text == matcherRule && p.builtin[matcherRule] && positional == 0 {
		p.matchers[args[attrName].str] = onlyDefines(args)
	}
}

func (p *parsed) settings(head lexeme, args map[string]value, positional int) {
	harmless := []string{
		"default_visibility", "default_testonly", "default_deprecation",
		"default_applicable_licenses", "default_package_metadata",
	}

	for key := range args {
		if positional > 0 || !slices.Contains(harmless, key) {
			p.doubtf(head.line, "package() sets %s", quoted(key, quotedWord))
		}
	}
}

// outputs refuses a target that would put a file where the sources of a proof are.
func (p *parsed) outputs(head lexeme, args map[string]value) {
	for _, key := range []string{attrName, "out", "outs"} {
		got, given := args[key]
		if !given {
			continue
		}

		if unreadable(got) {
			p.doubtf(head.line, "%s has outputs that cannot be read", quoted(head.text, quotedWord))
		}

		for _, out := range append([]string{got.str}, got.list...) {
			if shadows(out) || p.standsIn(ownName(out)) {
				p.doubtf(
					head.line,
					"%s makes %s, which would stand in for a source",
					quoted(head.text, quotedWord),
					quoted(out, quotedPath),
				)
			}
		}
	}
}

// unreadable tells a name of an output that is not the text Bazel reads: a glob, or one with an
// escape, such as "\163rc" for "src".
func unreadable(got value) bool {
	escaped := func(out string) bool { return strings.Contains(out, "\\") }
	if got.kind == kindString {
		return escaped(got.str)
	}

	return got.kind != kindList || got.str != "" || slices.ContainsFunc(got.list, escaped)
}

// ownName drops what precedes the ":" of a label of an output, which names the package itself.
func ownName(out string) string { return out[strings.LastIndexByte(out, ':')+1:] }

func shadows(out string) bool {
	out = ownName(out)

	return strings.HasSuffix(out, ".rt") || strings.HasSuffix(out, ".rs") ||
		strings.HasSuffix(out, ".antt") ||
		slices.ContainsFunc(StandardFolders(), func(folder string) bool {
			return strings.HasPrefix(out, folder+"/")
		})
}

func (p *parsed) declare(head lexeme, args map[string]value, expr *expression) {
	if head.text != libraryRule {
		p.outputs(head, args)
	}

	for key, got := range args {
		if got.kind == kindList && got.str != "" &&
			!slices.Contains([]string{attrSources, attrSpecs, attrProofs}, key) {
			args[key] = value{str: "", list: nil, kind: kindOther, respelt: false}
		}
	}

	out := call{args: args, rule: head.text, flaw: "", line: head.line}

	if expr.opaque || !typed(args) {
		out.flaw = "the call of " + head.text + " holds a value that cannot be read"
	}

	p.calls = append(p.calls, out)
}
