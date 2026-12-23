package claims

import (
	"slices"
	"strings"
)

// ends gives for each offset of a Rust text where what is open there ends. It agrees with rustEnd.
type ends struct {
	text   string
	brace  []int
	block  []int
	double []int
	single []int
	// raw is the nearest quote that at least so many # follow.
	raw []int
	// rawEnd is the end of a raw string that opens at the nearest quote.
	rawEnd int
	line   int
}

// rustCloses gives the offset after the brace that closes the one around each offset, which is
// past the end of the text where there is none. One pass from the end keeps it linear.
func rustCloses(text string) []int {
	size := len(text)
	filled := func(end int) []int { return slices.Repeat([]int{end}, size+second) }
	all := ends{
		text:   text,
		brace:  filled(size + 1),
		block:  filled(size),
		double: filled(size),
		single: filled(size),
		raw:    nil,
		rawEnd: size,
		line:   size,
	}

	for pos := size - 1; pos >= 0; pos-- {
		all.texts(pos)

		switch text[pos] {
		case '{':
			all.brace[pos] = all.brace[all.brace[pos+1]]
		case '}':
			all.brace[pos] = pos + 1
		default:
			all.brace[pos] = all.brace[all.unit(pos)]
		}
	}

	return all.brace
}

// texts gives where a comment or a literal ends whose text goes on at pos.
func (e *ends) texts(pos int) {
	e.block[pos], e.double[pos], e.single[pos] = e.block[pos+1], e.double[pos+1], e.single[pos+1]

	switch e.text[pos] {
	case '\n':
		e.line = pos
	case '\\':
		e.double[pos], e.single[pos] = e.double[pos+second], e.single[pos+second]
	case '\'':
		e.single[pos] = pos + 1
	case '"':
		e.double[pos] = pos + 1
		e.quote(pos)
	case '/':
		if byteAt(e.text, pos+1) == '*' {
			e.block[pos] = e.block[e.block[pos+second]]
		}
	case '*':
		if byteAt(e.text, pos+1) == '/' {
			e.block[pos] = pos + second
		}
	default:
	}
}

func (e *ends) quote(pos int) {
	before := pos - len(strings.TrimRight(e.text[:pos], "#"))

	e.rawEnd = len(e.text)
	if before < len(e.raw) {
		e.rawEnd = e.raw[before] + 1 + before
	}

	for count := 0; count == 0 || byteAt(e.text, pos+count) == '#'; count++ {
		if count == len(e.raw) {
			e.raw = append(e.raw, pos)
		}

		e.raw[count] = pos
	}
}

func (e *ends) comment(pos int, next byte) int {
	switch next {
	case '/':
		return e.line
	case '*':
		return e.block[pos+second]
	default:
		return pos + 1
	}
}

// unit gives where the unit at pos ends, as rustUnit does.
func (e *ends) unit(pos int) int {
	switch next := byteAt(e.text, pos+1); e.text[pos] {
	case '/':
		return e.comment(pos, next)
	case '"':
		return e.double[pos+1]
	case '\'':
		if next == '\\' || byteAt(e.text, pos+1+charSize(next)) == '\'' {
			return e.single[pos+1]
		}

		return pos + 1 + wordLength(e.text[pos+1:])
	case 'r':
		if rest := strings.TrimLeft(e.text[pos+1:], "#"); strings.HasPrefix(rest, "\"") {
			return e.rawEnd
		}
	default:
	}

	return pos + 1
}
