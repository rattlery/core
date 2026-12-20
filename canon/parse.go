package canon

import (
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	bom         = "\xef\xbb\xbf"
	maxDigits   = 16
	maxNumText  = "9007199254740991"
	numberBytes = "0123456789.eE+-"
	decimal     = 10
	hexDigits   = 4
	hexBase     = 16
	firstEscape = 0x20
)

type parser struct {
	data []byte
	pos  int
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

	scan := &parser{data: data, pos: 0}

	val, err := scan.value(0)
	if err != nil {
		return zero(), err
	}

	if scan.pos < len(data) {
		if isSpace(data[scan.pos]) {
			return zero(), fail(codeWhitespace)
		}

		return zero(), fail(codeTrailing)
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

func (p *parser) bad() error {
	if p.pos < len(p.data) && isSpace(p.data[p.pos]) {
		return fail(codeWhitespace)
	}

	return fail(codeSyntax)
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

	return zero(), p.bad()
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

	for i := range len(token) {
		if !isDigit(token[i]) {
			return false
		}
	}

	return true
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
	case len(token) > maxDigits, len(token) == maxDigits && token > maxNumText:
		return zero(), fail(codeNumberRange)
	}

	val := scalar(Number)
	for i := range len(token) {
		val.Number = val.Number*decimal + uint64(token[i]-'0')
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

	for {
		item, err := p.value(level + 1)
		if err != nil {
			return zero(), err
		}

		val.Items = append(val.Items, item)

		if p.eat(']') {
			return val, nil
		}

		if !p.eat(',') {
			return zero(), p.bad()
		}
	}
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

	for {
		member, err := p.member(level, val.Members)
		if err != nil {
			return zero(), err
		}

		val.Members = append(val.Members, member)

		if p.eat('}') {
			return val, nil
		}

		if !p.eat(',') {
			return zero(), p.bad()
		}
	}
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
	if char, ok := p.peek(); !ok || char != '"' {
		return Member{Key: "", Value: zero()}, p.bad()
	}

	key, err := p.str()
	if err == nil {
		err = keyFault(key, before)
	}

	if err == nil && !p.eat(':') {
		err = p.bad()
	}

	if err != nil {
		return Member{Key: "", Value: zero()}, err
	}

	val, err := p.value(level + 1)

	return Member{Key: key, Value: val}, err
}

func (p *parser) str() (string, error) {
	p.pos++

	var out []byte

	for {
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
		case char == '\\':
			var err error

			out, err = p.escape(out)
			if err != nil {
				return "", err
			}
		default:
			out = append(out, char)

			p.pos++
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
