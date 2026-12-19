// Package accept decides whether an upload manifest is accepted.
package accept

import (
	"unicode/utf8"
)

type kind int

const (
	kindString kind = iota
	kindNumber
	kindLiteral
	kindArray
	kindObject
)

const (
	maxDepth       = 8
	firstPrintable = 0x20
)

type member struct {
	key string
	val value
}

type value struct {
	raw     string
	members []member
	items   []value
	kind    kind
}

type parser struct {
	data []byte
	pos  int
	dup  bool
}

func none() value {
	return value{raw: "", members: nil, items: nil, kind: kindString}
}

type parsed struct {
	root value
	dup  bool
	ok   bool
}

func parse(data []byte) parsed {
	if !utf8.Valid(data) {
		return parsed{root: none(), dup: false, ok: false}
	}

	prs := &parser{data: data, pos: 0, dup: false}
	prs.space()

	root, ok := prs.value(0)
	if !ok {
		return parsed{root: none(), dup: false, ok: false}
	}

	prs.space()

	if prs.pos != len(prs.data) {
		return parsed{root: none(), dup: false, ok: false}
	}

	return parsed{root: root, dup: prs.dup, ok: true}
}

func (p *parser) space() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) peek() byte {
	if p.pos < len(p.data) {
		return p.data[p.pos]
	}

	return 0
}

func (p *parser) value(depth int) (value, bool) {
	if depth > maxDepth {
		return none(), false
	}

	switch client := p.peek(); {
	case client == '{':
		return p.object(depth)
	case client == '[':
		return p.array(depth)
	case client == '"':
		s, ok := p.str()

		return value{raw: s, members: nil, items: nil, kind: kindString}, ok
	case client == '-' || (client >= '0' && client <= '9'):
		s, ok := p.number()

		return value{raw: s, members: nil, items: nil, kind: kindNumber}, ok
	}

	for _, lit := range []string{"true", "false", "null"} {
		if p.hasPrefix(lit) {
			p.pos += len(lit)

			return value{raw: lit, members: nil, items: nil, kind: kindLiteral}, true
		}
	}

	return none(), false
}

func (p *parser) hasPrefix(s string) bool {
	return len(p.data)-p.pos >= len(s) && string(p.data[p.pos:p.pos+len(s)]) == s
}

func (p *parser) object(depth int) (value, bool) {
	result := value{raw: "", members: nil, items: nil, kind: kindObject}
	seen := map[string]struct{}{}
	p.pos++
	p.space()

	if p.peek() == '}' {
		p.pos++

		return result, true
	}

	for {
		p.space()

		mem, ok := p.pair(depth)
		if !ok {
			return none(), false
		}

		if _, dup := seen[mem.key]; dup {
			p.dup = true
		}

		seen[mem.key] = struct{}{}
		result.members = append(result.members, mem)

		p.space()

		switch p.peek() {
		case ',':
			p.pos++
		case '}':
			p.pos++

			return result, true
		default:
			return none(), false
		}
	}
}

func (p *parser) pair(depth int) (member, bool) {
	if p.peek() != '"' {
		return member{key: "", val: none()}, false
	}

	key, valid := p.str()
	if !valid {
		return member{key: "", val: none()}, false
	}

	p.space()

	if p.peek() != ':' {
		return member{key: "", val: none()}, false
	}

	p.pos++
	p.space()

	val, valid := p.value(depth + 1)

	return member{key: key, val: val}, valid
}

func (p *parser) array(depth int) (value, bool) {
	arr := value{raw: "", members: nil, items: nil, kind: kindArray}
	p.pos++
	p.space()

	if p.peek() == ']' {
		p.pos++

		return arr, true
	}

	for {
		p.space()

		item, ok := p.value(depth + 1)
		if !ok {
			return none(), false
		}

		arr.items = append(arr.items, item)

		p.space()

		switch p.peek() {
		case ',':
			p.pos++
		case ']':
			p.pos++

			return arr, true
		default:
			return none(), false
		}
	}
}

func (p *parser) str() (string, bool) {
	p.pos++
	start := p.pos

	for p.pos < len(p.data) {
		client := p.data[p.pos]

		switch {
		case client == '"':
			s := string(p.data[start:p.pos])
			p.pos++

			return s, true
		case client < firstPrintable:
			return "", false
		case client == '\\':
			if !p.escape() {
				return "", false
			}
		default:
			p.pos++
		}
	}

	return "", false
}

func (p *parser) escape() bool {
	p.pos++

	switch p.peek() {
	case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
		p.pos++

		return true
	case 'u':
		p.pos++

		for range 4 {
			if !isHex(p.peek()) {
				return false
			}

			p.pos++
		}

		return true
	}

	return false
}

func (p *parser) number() (string, bool) {
	start := p.pos

	if p.peek() == '-' {
		p.pos++
	}

	switch c := p.peek(); {
	case c == '0':
		p.pos++
	case c >= '1' && c <= '9':
		p.digits()
	default:
		return "", false
	}

	if !p.fraction() || !p.exponent() {
		return "", false
	}

	return string(p.data[start:p.pos]), true
}

func (p *parser) fraction() bool {
	if p.peek() != '.' {
		return true
	}

	p.pos++

	return p.digits()
}

func (p *parser) exponent() bool {
	if c := p.peek(); c != 'e' && c != 'E' {
		return true
	}

	p.pos++

	if c := p.peek(); c == '+' || c == '-' {
		p.pos++
	}

	return p.digits()
}

func (p *parser) digits() bool {
	start := p.pos

	for p.peek() >= '0' && p.peek() <= '9' {
		p.pos++
	}

	return p.pos > start
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
