package cargolist

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxBuildFile = 1 << 20
	maxNesting   = 32
	maxTokens    = 1 << 18
	tripleQuote  = 3
)

var errSyntax = errors.New("cargolist: not read in full")

type kind int

const (
	kindEnd kind = iota
	kindLine
	kindWord
	kindString
	kindNumber
	kindMark
)

type token struct {
	text string
	kind kind
}

type lexer struct {
	text   string
	tokens []token
	at     int
	open   int
	raw    bool
}

func lex(data []byte) ([]token, error) {
	if len(data) > maxBuildFile || !utf8.Valid(data) {
		return nil, errSyntax
	}

	reader := &lexer{
		text:   strings.ReplaceAll(string(data), "\r\n", "\n"),
		tokens: nil,
		at:     0,
		open:   0,
		raw:    false,
	}

	for reader.at < len(reader.text) {
		err := reader.next()
		if err != nil || len(reader.tokens) > maxTokens {
			return nil, errSyntax
		}
	}

	reader.add(kindEnd, "")

	return reader.tokens, nil
}

func (l *lexer) add(what kind, text string) {
	l.tokens = append(l.tokens, token{kind: what, text: text})
}

func wordByte(char byte) bool {
	return char == '_' || char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' ||
		char >= '0' && char <= '9'
}

func (l *lexer) next() error {
	char := l.text[l.at]

	switch {
	case char == ' ' || char == '\t':
		l.at++
	case char == '\n':
		l.newline()
	case char == '#':
		end := strings.IndexByte(l.text[l.at:], '\n')
		if end < 0 {
			end = len(l.text) - l.at
		}

		l.at += end
	case char == '"' || char == '\'':
		l.raw = false

		return l.quoted()
	case wordByte(char):
		return l.word()
	default:
		l.mark(char)
	}

	return nil
}

func (l *lexer) newline() {
	l.at++

	if l.open == 0 {
		l.add(kindLine, "")
	}
}

func (l *lexer) mark(char byte) {
	switch char {
	case '(', '[', '{':
		l.open++
	case ')', ']', '}':
		l.open--
	default:
	}

	if strings.HasPrefix(l.text[l.at:], "**") {
		l.add(kindMark, "**")
		l.at += 2

		return
	}

	l.add(kindMark, string(char))
	l.at++
}

func (l *lexer) word() error {
	start := l.at
	for l.at < len(l.text) && wordByte(l.text[l.at]) {
		l.at++
	}

	word := l.text[start:l.at]

	if l.at < len(l.text) && (l.text[l.at] == '"' || l.text[l.at] == '\'') {
		if word != "r" {
			return errSyntax
		}

		l.raw = true

		return l.quoted()
	}

	what := kindWord
	if word[0] >= '0' && word[0] <= '9' {
		what = kindNumber
	}

	l.add(what, word)

	return nil
}

func (l *lexer) quoted() error {
	quote := l.text[l.at : l.at+1]
	if strings.HasPrefix(l.text[l.at:], strings.Repeat(quote, tripleQuote)) {
		quote = strings.Repeat(quote, tripleQuote)
	}

	l.at += len(quote)

	var out []byte

	for l.at < len(l.text) {
		if strings.HasPrefix(l.text[l.at:], quote) {
			l.at += len(quote)
			l.add(kindString, string(out))

			return nil
		}

		char := l.text[l.at]
		if char == '\n' && len(quote) == 1 {
			break
		}

		if char == '\\' {
			plain, err := l.escape()
			if err != nil {
				return err
			}

			out = append(out, plain...)

			continue
		}

		out = append(out, char)
		l.at++
	}

	return errSyntax
}

func (l *lexer) escape() (string, error) {
	if l.at+1 >= len(l.text) {
		return "", errSyntax
	}

	next := l.text[l.at+1]
	l.at += 2

	if l.raw {
		return string([]byte{'\\', next}), nil
	}

	plain, known := map[byte]string{
		'n': "\n", 't': "\t", 'r': "\r", '"': "\"", '\'': "'", '\\': "\\", '\n': "",
	}[next]
	if !known {
		return "", errSyntax
	}

	return plain, nil
}

// A value is a string, an int, a bool, nil, a list or a dictionary of such values.
type argument struct {
	value any
	name  string
}

type call struct {
	name string
	args []argument
}

type parser struct {
	tokens []token
	at     int
}

// A BUILD file is read only when every statement is one call with literal values.
func parseBuild(data []byte) ([]call, error) {
	tokens, err := lex(data)
	if err != nil {
		return nil, err
	}

	reader := &parser{tokens: tokens, at: 0}

	var calls []call

	for {
		switch next := reader.take(); {
		case next.kind == kindEnd:
			return calls, nil
		case next.kind == kindLine || next.text == ";" && next.kind == kindMark:
		case next.kind == kindWord:
			one, err := reader.call(next.text)
			if err != nil {
				return nil, err
			}

			calls = append(calls, one)
		default:
			return nil, errSyntax
		}
	}
}

func (p *parser) peek() token {
	return p.tokens[min(p.at, len(p.tokens)-1)]
}

func (p *parser) take() token {
	next := p.peek()
	p.at++

	return next
}

func (p *parser) eat(mark string) bool {
	next := p.peek()
	if next.kind != kindMark || next.text != mark {
		return false
	}

	p.at++

	return true
}

func (p *parser) call(name string) (call, error) {
	out := call{name: name, args: nil}
	if !p.eat("(") {
		return out, errSyntax
	}

	err := p.list(")", func() error {
		one, err := p.argument()
		out.args = append(out.args, one)

		return err
	})
	if err != nil {
		return out, err
	}

	end := p.peek()
	if end.kind != kindLine && end.kind != kindEnd && end.text != ";" {
		return out, errSyntax
	}

	return out, nil
}

func (p *parser) list(end string, item func() error) error {
	for !p.eat(end) {
		err := item()
		if err != nil {
			return err
		}

		if !p.eat(",") {
			if p.eat(end) {
				return nil
			}

			return errSyntax
		}
	}

	return nil
}

func (p *parser) argument() (argument, error) {
	out := argument{name: "", value: nil}

	if p.peek().kind == kindWord && p.tokens[p.at+1].text == "=" &&
		p.tokens[p.at+1].kind == kindMark {
		out.name = p.take().text
		p.at++
	}

	var err error

	out.value, err = p.value(0)

	return out, err
}

func (p *parser) value(depth int) (any, error) {
	if depth > maxNesting {
		return nil, errSyntax
	}

	next := p.take()

	switch next.kind {
	case kindString:
		return next.text, nil
	case kindNumber:
		return number(next.text)
	case kindWord:
		return constant(next.text)
	case kindMark:
		return p.compound(next.text, depth)
	case kindEnd, kindLine:
		return nil, errSyntax
	default:
	}

	return nil, errSyntax
}

func number(text string) (any, error) {
	value, err := strconv.Atoi(text)
	if err != nil {
		return nil, errSyntax
	}

	return value, nil
}

func constant(word string) (any, error) {
	value, known := map[string]any{"True": true, "False": false, "None": nil}[word]
	if !known {
		return nil, errSyntax
	}

	return value, nil
}

func (p *parser) compound(mark string, depth int) (any, error) {
	switch mark {
	case "-":
		next := p.take()
		if next.kind != kindNumber {
			return nil, errSyntax
		}

		return number("-" + next.text)
	case "[":
		out := []any{}

		return out, p.list("]", func() error {
			one, err := p.value(depth + 1)
			out = append(out, one)

			return err
		})
	case "{":
		out := map[string]any{}

		return out, p.list("}", func() error { return p.entry(out, depth) })
	default:
		return nil, errSyntax
	}
}

func (p *parser) entry(into map[string]any, depth int) error {
	key := p.take()
	if key.kind != kindString || !p.eat(":") {
		return errSyntax
	}

	value, err := p.value(depth + 1)
	into[key.text] = value

	return err
}
