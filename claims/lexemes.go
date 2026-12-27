package claims

import (
	"strings"
	"unicode/utf8"
)

const tripled = 3

type moduleLexer struct {
	dead map[byte]int
	open map[byte]bool
	text string
}

// starlarkTokens gives the strings, words and single marks of Starlark, without its comments.
func starlarkTokens(text string) []string {
	lex := moduleLexer{text: text, dead: map[byte]int{}, open: map[byte]bool{}}

	var tokens []string

	for start := 0; start < len(text); {
		end, keep := lex.lexeme(start)
		if keep {
			tokens = append(tokens, text[start:end])
		}

		start = end
	}

	return tokens
}

func (l *moduleLexer) lexeme(start int) (int, bool) {
	switch char := l.text[start]; {
	case char == '#':
		if length := strings.IndexByte(l.text[start:], '\n'); length >= 0 {
			return start + length, false
		}

		return len(l.text), false
	case char == '"' || char == '\'':
		return l.quoted(start), true
	case wordByte(char):
		end := start + 1
		for end < len(l.text) && wordByte(l.text[end]) {
			end++
		}

		return end, true
	case strings.IndexByte("\t\n\f\r ", char) >= 0:
		return start + 1, false
	default:
		_, size := utf8.DecodeRuneInString(l.text[start:])

		return start + size, true
	}
}

// quoted gives the end of the string at start, or of the quote alone where no string ends.
func (l *moduleLexer) quoted(start int) int {
	quote := l.text[start]
	triple := strings.Repeat(l.text[start:start+1], tripled)

	if !l.open[quote] && strings.HasPrefix(l.text[start:], triple) {
		if length := strings.Index(l.text[start+tripled:], triple); length >= 0 {
			return start + tripled + length + tripled
		}

		l.open[quote] = true
	}

	// A quote that a failed scan passed over was escaped, so its own scan fails at the same place.
	if start >= l.dead[quote] {
		end, closed := endOfQuoted(l.text, start)
		if closed {
			return end
		}

		l.dead[quote] = end
	}

	return start + 1
}

func endOfQuoted(text string, start int) (int, bool) {
	end := start + 1

	for ; end < len(text) && text[end] != '\n'; end++ {
		switch text[end] {
		case text[start]:
			return end + 1, true
		case '\\':
			if end+1 >= len(text) || text[end+1] == '\n' {
				return end, false
			}

			end++
		default:
		}
	}

	return end, false
}
