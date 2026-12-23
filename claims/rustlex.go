package claims

import "strings"

// The lengths of Rattle's scan.rt. What has no end reaches the end of the text.

func rustSpace(char byte) bool { return strings.IndexByte(" \t\n\f\r", char) >= 0 }

func byteAt(text string, pos int) byte {
	if pos < len(text) {
		return text[pos]
	}

	return 0
}

// rustUnit gives the length of the comment, literal or byte at pos, and whether it holds no code.
func rustUnit(text string, pos int) (int, bool) {
	rest := text[pos:]

	switch rest[0] {
	case '/':
		size := rustComment(rest)

		return max(size, 1), size > 0
	case '"', '\'':
		return rustQuoted(rest)
	case 'r':
		size := rustRaw(rest)

		return max(size, 1), size > 0
	default:
		return 1, false
	}
}

func rustComment(text string) int {
	switch {
	case strings.HasPrefix(text, "//"):
		if end := strings.IndexByte(text, '\n'); end >= 0 {
			return end
		}

		return len(text)
	case strings.HasPrefix(text, "/*"):
		return rustBlock(text)
	default:
		return 0
	}
}

func rustBlock(text string) int {
	depth := 1

	for pos := len("/*"); pos+1 < len(text); pos++ {
		switch text[pos : pos+2] {
		case "/*":
			depth++
			pos++
		case "*/":
			depth--
			pos++

			if depth == 0 {
				return pos + 1
			}
		default:
		}
	}

	return len(text)
}

// rustQuoted tells a string or a character from a lifetime, which is code.
func rustQuoted(text string) (int, bool) {
	first := byteAt(text, 1)

	switch {
	case text[0] == '"' || first == '\\' || byteAt(text, 1+charSize(first)) == '\'':
		return closingQuote(text), true
	case isWord(first):
		return 1 + wordLength(text[1:]), false
	default:
		return 1, false
	}
}

func charSize(first byte) int {
	const two, three, four = 0xC0, 0xE0, 0xF0

	switch {
	case first < two:
		return 1
	case first < three:
		return len("é")
	case first < four:
		return len("∀")
	default:
		return len("𝓁")
	}
}

func closingQuote(text string) int {
	for pos := 1; pos < len(text); pos++ {
		switch text[pos] {
		case '\\':
			pos++
		case text[0]:
			return pos + 1
		default:
		}
	}

	return len(text)
}

// rustRaw gives the length of the raw string at the r of its prefix, or 0.
func rustRaw(text string) int {
	open := 1
	for byteAt(text, open) == '#' {
		open++
	}

	if byteAt(text, open) != '"' {
		return 0
	}

	mark := "\"" + text[1:open]
	if end := strings.Index(text[open+1:], mark); end >= 0 {
		return open + 1 + end + len(mark)
	}

	return len(text)
}

// rustPrefixed gives the length of a literal that starts with a letter, or 0.
func rustPrefixed(text string) int {
	letters := wordLength(text[:min(len(text), len("br_"))])

	switch text[:letters] {
	case "r":
		return rustRaw(text)
	case "br", "cr":
		if size := rustRaw(text[1:]); size > 0 {
			return 1 + size
		}
	case "b", "c":
		return rustByte(text)
	default:
	}

	return 0
}

func rustByte(text string) int {
	switch mark := text[1:]; {
	case strings.HasPrefix(mark, "\""):
	case text[0] != 'b' || !strings.HasPrefix(mark, "'"):
		return 0
	case isWord(byteAt(mark, 1)) && byteAt(mark, len("'x")) != '\'':
		return 0
	default:
	}

	size, _ := rustQuoted(text[1:])

	return 1 + size
}

// rustEnd gives the offset after the bracket that closes the one at start, or -1, and calls hide
// for each part between that holds no code. A body counts only braces, a macro and an attribute
// every bracket alike.
func rustEnd(text string, start int, brackets string, hide func(from, end int)) int {
	depth := 0

	for pos := start; pos < len(text); {
		size, hidden := rustUnit(text, pos)
		if hidden {
			hide(pos, pos+size)
		} else if at := strings.IndexByte(brackets, text[pos]); at >= 0 {
			depth += []int{1, -1}[at%len("{}")]
		}

		pos += size

		if depth == 0 {
			return pos
		}
	}

	return -1
}
