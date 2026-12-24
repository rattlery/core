package claims

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	quotedWord = 40
	quotedName = 60
	quotedPath = 100

	quoteMarks = "\"\u201c\u201d\u201e\u201f\u2033\u2036\u301d\u301e\uff02"
)

// quoted shows text of a package between quotes as it is written, cut to so many characters. What
// it holds can neither end the quotes nor hide or turn the text around it.
func quoted(text string, limit int) string {
	out := []rune{'"'}

	for _, char := range text {
		if len(out) > limit {
			break
		}

		switch {
		case strings.ContainsRune(quoteMarks, char):
			char = '\''
		case !strconv.IsPrint(char):
			char = utf8.RuneError
		default:
		}

		out = append(out, char)
	}

	return string(append(out, '"'))
}
