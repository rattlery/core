package canon

import (
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	bom         = "\xef\xbb\xbf"
	numberBytes = "0123456789.eE+-"
	decimal     = 10
	hexDigits   = 4
	hexBase     = 16
	firstEscape = 0x20
	minStack    = 16
	growth      = 2
)

type parser struct {
	data    []byte
	items   []Value
	members []Member
	pos     int
}

func Parse(data []byte, limit int) (Value, error) {
	switch {
	case len(data) == 0:
		return zero(), fail(codeEmpty)
	case len(data) > capFor(limit):
		return zero(), fail(codeTooLarge)
	case !utf8.Valid(data):
		return zero(), fail(codeBadUTF8)
	case strings.HasPrefix(string(data), bom):
		return zero(), fail(codeBOM)
	}

	scan := &parser{data: data, items: nil, members: nil, pos: 0}

	val, err := scan.value(0)
	if err != nil {
		return zero(), err
	}

	if scan.pos < len(data) {
		return zero(), scan.fault(codeTrailing)
	}

	return val, nil
}

func isSpace(char byte) bool {
	return char == ' ' || char == '\t' || char == '\n' || char == '\r'
}

func isLetter(char byte) bool {
	return char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z'
}

func isDigit(char byte) bool {
	return char >= '0' && char <= '9'
}

func (p *parser) fault(other string) error {
	if p.pos < len(p.data) && isSpace(p.data[p.pos]) {
		return fail(codeWhitespace)
	}

	return fail(other)
}

func push[T any](stack []T, item T) []T {
	if len(stack) == cap(stack) {
		grown := make([]T, len(stack), max(growth*cap(stack), minStack))
		copy(grown, stack)
		stack = grown
	}

	return append(stack, item)
}

func (p *parser) peek() (byte, bool) {
	if p.pos >= len(p.data) {
		return 0, false
	}

	return p.data[p.pos], true
}

func (p *parser) eat(want byte) bool {
	char, ok := p.peek()
	if ok && char == want {
		p.pos++

		return true
	}

	return false
}

func (p *parser) value(level int) (Value, error) {
	char, ok := p.peek()

	switch {
	case !ok:
		return zero(), fail(codeSyntax)
	case char == '{':
		return p.object(level)
	case char == '[':
		return p.array(level)
	case char == '"':
		return p.text()
	case char == '-':
		return zero(), fail(codeNumber)
	case isDigit(char):
		return p.number()
	case isLetter(char):
		return p.word()
	}

	return zero(), p.fault(codeSyntax)
}

func (p *parser) text() (Value, error) {
	content, err := p.str()
	if err != nil {
		return zero(), err
	}

	val := scalar(String)
	val.Text = content

	return val, nil
}

func (p *parser) word() (Value, error) {
	start := p.pos
	for p.pos < len(p.data) && isLetter(p.data[p.pos]) {
		p.pos++
	}

	switch string(p.data[start:p.pos]) {
	case "true":
		val := scalar(Bool)
		val.Flag = true

		return val, nil
	case "false":
		return scalar(Bool), nil
	case "null":
		return zero(), fail(codeNull)
	}

	return zero(), fail(codeSyntax)
}

func canonicalNumber(token string) bool {
	if token == "0" {
		return true
	}

	if token[0] == '0' {
		return false
	}

	for idx := range len(token) {
		if !isDigit(token[idx]) {
			return false
		}
	}

	return true
}

func overRange(token string) bool {
	top := strconv.FormatUint(MaxNumber, decimal)

	return len(token) > len(top) || len(token) == len(top) && token > top
}

func (p *parser) number() (Value, error) {
	start := p.pos
	for p.pos < len(p.data) && strings.IndexByte(numberBytes, p.data[p.pos]) >= 0 {
		p.pos++
	}

	token := string(p.data[start:p.pos])

	switch {
	case !canonicalNumber(token):
		return zero(), fail(codeNumber)
	case overRange(token):
		return zero(), fail(codeNumberRange)
	}

	val := scalar(Number)
	for idx := range len(token) {
		val.Number = val.Number*decimal + uint64(token[idx]-'0')
	}

	return val, nil
}

func (p *parser) array(level int) (Value, error) {
	if level == MaxDepth {
		return zero(), fail(codeDepth)
	}

	p.pos++

	val := scalar(Array)
	if p.eat(']') {
		return val, nil
	}

	mark := len(p.items)

	for {
		item, err := p.value(level + 1)
		if err != nil {
			return zero(), err
		}

		p.items = push(p.items, item)

		if p.eat(']') {
			break
		}

		if !p.eat(',') {
			return zero(), p.fault(codeSyntax)
		}
	}

	val.Items = make([]Value, len(p.items)-mark)
	copy(val.Items, p.items[mark:])
	clear(p.items[mark:])
	p.items = p.items[:mark]

	return val, nil
}

func (p *parser) object(level int) (Value, error) {
	if level == MaxDepth {
		return zero(), fail(codeDepth)
	}

	p.pos++

	val := scalar(Object)
	if p.eat('}') {
		return val, nil
	}

	mark := len(p.members)

	for {
		member, err := p.member(level, p.members[mark:])
		if err != nil {
			return zero(), err
		}

		p.members = push(p.members, member)

		if p.eat('}') {
			break
		}

		if !p.eat(',') {
			return zero(), p.fault(codeSyntax)
		}
	}

	val.Members = make([]Member, len(p.members)-mark)
	copy(val.Members, p.members[mark:])
	clear(p.members[mark:])
	p.members = p.members[:mark]

	return val, nil
}

func keyFault(key string, before []Member) error {
	if len(before) == 0 {
		return nil
	}

	last := before[len(before)-1].Key

	switch {
	case key == last:
		return fail(codeDupKey)
	case key < last:
		return fail(codeKeyOrder)
	}

	return nil
}

func (p *parser) member(level int, before []Member) (Member, error) {
	none := Member{Key: "", Value: zero()}

	if char, ok := p.peek(); !ok || char != '"' {
		return none, p.fault(codeSyntax)
	}

	key, err := p.str()
	if err != nil {
		return none, err
	}

	err = keyFault(key, before)
	if err != nil {
		return none, err
	}

	if !p.eat(':') {
		return none, p.fault(codeSyntax)
	}

	val, err := p.value(level + 1)
	if err != nil {
		return none, err
	}

	return Member{Key: key, Value: val}, nil
}

func plain(char byte) bool {
	return char != '"' && char != '\\' && char >= firstEscape
}

func (p *parser) str() (string, error) {
	p.pos++

	var out []byte

	for {
		start := p.pos
		for p.pos < len(p.data) && plain(p.data[p.pos]) {
			p.pos++
		}

		out = append(out, p.data[start:p.pos]...)

		char, ok := p.peek()

		switch {
		case !ok:
			return "", fail(codeSyntax)
		case char == '"':
			p.pos++

			return string(out), nil
		case char == 0:
			return "", fail(codeNUL)
		case char < firstEscape:
			return "", fail(codeControl)
		}

		var err error

		out, err = p.escape(out)
		if err != nil {
			return "", err
		}
	}
}

func (p *parser) escape(out []byte) ([]byte, error) {
	p.pos++

	char, ok := p.peek()
	if !ok {
		return nil, fail(codeSyntax)
	}

	p.pos++

	switch char {
	case '"', '\\':
		return append(out, char), nil
	case 'b':
		return append(out, '\b'), nil
	case 'f':
		return append(out, '\f'), nil
	case 'n':
		return append(out, '\n'), nil
	case 'r':
		return append(out, '\r'), nil
	case 't':
		return append(out, '\t'), nil
	case 'u':
		return p.unicode(out)
	}

	return nil, fail(codeEscape)
}

func (p *parser) unicode(out []byte) ([]byte, error) {
	var code rune

	upper := false

	for range hexDigits {
		char, ok := p.peek()
		if !ok {
			return nil, fail(codeSyntax)
		}

		digit, valid := hexValue(char)
		if !valid {
			return nil, fail(codeEscape)
		}

		upper = upper || char >= 'A' && char <= 'F'
		code = code*hexBase + digit
		p.pos++
	}

	err := unicodeFault(code, upper)
	if err != nil {
		return nil, err
	}

	return append(out, byte(code)), nil
}

func unicodeFault(code rune, upper bool) error {
	switch {
	case utf16.IsSurrogate(code):
		return fail(codeSurrogate)
	case code == 0:
		return fail(codeNUL)
	case upper, code >= firstEscape, strings.ContainsRune("\b\t\n\f\r", code):
		return fail(codeEscape)
	}

	return nil
}

func hexValue(char byte) (rune, bool) {
	switch {
	case isDigit(char):
		return rune(char - '0'), true
	case char >= 'a' && char <= 'f':
		return rune(char-'a') + decimal, true
	case char >= 'A' && char <= 'F':
		return rune(char-'A') + decimal, true
	}

	return 0, false
}
