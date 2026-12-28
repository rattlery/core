package claims

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

type kind int

const (
	kindString kind = iota + 1
	kindInt
	kindBool
	kindList
	// kindSelect and kindNamed are what only a processor attribute takes.
	kindSelect
	kindNamed
)

type value struct {
	str  string
	list []string
	kind kind
	// respelt is a string with escapes or brackets in the file.
	respelt bool
}

type call struct {
	args map[string]value
	rule string
	// flaw says why the call at line cannot be taken.
	flaw string
	line int
}

func (c *call) text(key string) string {
	if c.args[key].kind != kindString {
		return ""
	}

	return c.args[key].str
}

func (c *call) list(key string) []string { return c.args[key].list }

var errSyntax = errors.New("its BUILD file does more than call the Rattle rules with plain values")

type lexer struct {
	text     string
	at       int
	standard bool
}

type token struct {
	text   string
	quoted bool
}

func (l *lexer) skip() {
	for l.at < len(l.text) {
		switch l.text[l.at] {
		case ' ', '\t', '\r', '\n':
			l.at++
		case '#':
			end := strings.IndexByte(l.text[l.at:], '\n')
			if end < 0 {
				l.at = len(l.text)
			} else {
				l.at += end
			}
		default:
			return
		}
	}
}

func wordByte(char byte) bool {
	return char == '_' || char >= '0' && char <= '9' || char|0x20 >= 'a' && char|0x20 <= 'z'
}

func (l *lexer) next() (token, error) {
	l.skip()

	if l.at >= len(l.text) {
		return token{text: "", quoted: false}, nil
	}

	start, char := l.at, l.text[l.at]
	l.at++

	switch {
	case strings.IndexByte("()[],=", char) >= 0:
		return token{text: string(char), quoted: false}, nil
	case wordByte(char):
		for l.at < len(l.text) && wordByte(l.text[l.at]) {
			l.at++
		}

		return token{text: l.text[start:l.at], quoted: false}, nil
	case char == '"' || char == '\'':
		return l.quoted(char)
	default:
		return token{}, errSyntax
	}
}

func (l *lexer) quoted(quote byte) (token, error) {
	end := strings.IndexByte(l.text[l.at:], quote)
	if end < 0 {
		return token{}, errSyntax
	}

	body := l.text[l.at : l.at+end]
	l.at += end + 1

	triple := body == "" && l.at < len(l.text) && l.text[l.at] == quote
	if triple || strings.ContainsAny(body, "\\\n") {
		return token{}, errSyntax
	}

	return token{text: body, quoted: true}, nil
}

func (l *lexer) is(want string) bool {
	mark := l.at

	got, err := l.next()
	if err == nil && !got.quoted && got.text == want {
		return true
	}

	l.at = mark

	return false
}

func (l *lexer) str() (string, error) {
	got, err := l.next()
	if err != nil || !got.quoted {
		return "", errSyntax
	}

	return got.text, nil
}

func (l *lexer) strings(end string) ([]string, error) {
	out := []string{}

	for !l.is(end) {
		item, err := l.str()
		if err != nil {
			return nil, err
		}

		out = append(out, item)

		if !l.is(",") {
			if !l.is(end) {
				return nil, errSyntax
			}

			break
		}
	}

	return out, nil
}

func (l *lexer) value() (value, error) {
	if l.is("[") {
		list, err := l.strings("]")

		return value{str: "", list: list, kind: kindList, respelt: false}, err
	}

	got, err := l.next()

	switch {
	case err != nil:
		return value{}, err
	case got.quoted:
		return value{str: got.text, list: nil, kind: kindString, respelt: false}, nil
	case got.text == pyTrue || got.text == "False":
		return value{str: got.text, list: nil, kind: kindBool, respelt: false}, nil
	case got.text != "" && strings.Trim(got.text, "0123456789") == "":
		return value{str: got.text, list: nil, kind: kindInt, respelt: false}, nil
	default:
		return value{}, errSyntax
	}
}

func (l *lexer) glob() (value, error) {
	out := value{str: globbed, list: nil, kind: kindList, respelt: false}

	if !l.is("(") || !l.is("[") {
		return out, errSyntax
	}

	patterns, err := l.strings("]")
	out.list = patterns

	if err != nil {
		return out, err
	}

	options, err := l.globOptions()
	if _, excluded := options["exclude"]; excluded {
		out.str = ""
	}

	return out, err
}

func (l *lexer) globOptions() (map[string]value, error) {
	taken := map[string]value{}

	for !l.is(")") {
		if !l.is(",") {
			return taken, errSyntax
		}

		if l.is(")") {
			break
		}

		key, err := l.keyword(taken)
		if err != nil {
			return taken, err
		}

		taken[key], err = l.value()
		if err != nil {
			return taken, err
		}

		if !globKeyword(key, taken[key]) {
			return taken, errSyntax
		}
	}

	return taken, nil
}

func globKeyword(key string, got value) bool {
	return got.kind == map[string]kind{"exclude": kindList, "allow_empty": kindBool}[key]
}

func (l *lexer) keyword(taken map[string]value) (string, error) {
	key, err := l.next()

	_, twice := taken[key.text]
	if err != nil || key.quoted || key.text == "" || !wordByte(key.text[0]) || twice || !l.is("=") {
		return "", errSyntax
	}

	return key.text, nil
}

func (l *lexer) args() (map[string]value, error) {
	args := map[string]value{}

	for !l.is(")") {
		key, err := l.keyword(args)
		if err != nil {
			return nil, err
		}

		read := l.value
		if slices.Contains([]string{attrSources, attrSpecs, attrProofs}, key) && l.is("glob") {
			read = l.glob
		}

		args[key], err = read()
		if err != nil {
			return nil, err
		}

		if !l.is(",") {
			if !l.is(")") {
				return nil, errSyntax
			}

			break
		}
	}

	return args, nil
}

func (l *lexer) load() error {
	names, err := l.strings(")")
	rules := rulesFile

	if l.standard {
		rules = standardRules
	}

	if err != nil || len(names) == 0 || names[0] != rules {
		return fmt.Errorf("%w: it may load only %s", errSyntax, rules)
	}

	for _, name := range names[1:] {
		if !slices.Contains([]string{libraryRule, testRule, binaryRule}, name) {
			return errSyntax
		}
	}

	return nil
}

// typed refuses a value that Bazel reads and this parser would take for empty.
func typed(args map[string]value) bool {
	for key, got := range args {
		switch key {
		case attrDeps, attrTestDeps, attrSources, attrUnproved, attrOpenTests, attrAxioms:
			if got.kind != kindList {
				return false
			}
		case attrName, wordCrate:
			if got.kind != kindString {
				return false
			}
		default:
		}
	}

	return true
}

func (l *lexer) statement(rule string) ([]call, error) {
	if l.standard && rule == filegroupRule {
		return nil, l.group()
	}

	switch rule {
	case loadStatement:
		return nil, l.load()
	case libraryRule, testRule, binaryRule, packageRule:
		return l.declaration(rule)
	default:
		return nil, errSyntax
	}
}

func (l *lexer) declaration(rule string) ([]call, error) {
	args, err := l.args()
	if err != nil || !typed(args) {
		return nil, errSyntax
	}

	_, visibility := args["default_visibility"]
	if rule == packageRule && (len(args) != 1 || !visibility) {
		return nil, errSyntax
	}

	return []call{{args: args, rule: rule, flaw: "", line: 0}}, nil
}

func parseStandard(text string) ([]call, error) {
	return parseCalls(&lexer{text: text, at: 0, standard: true})
}

func parseCalls(lex *lexer) ([]call, error) {
	var calls []call

	for {
		rule, err := lex.next()

		switch {
		case err != nil:
			return nil, err
		case rule.text == "" && !rule.quoted:
			return calls, nil
		case rule.quoted || !lex.is("("):
			return nil, errSyntax
		}

		found, err := lex.statement(rule.text)
		if err != nil {
			return nil, err
		}

		calls = append(calls, found...)
	}
}
