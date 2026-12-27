package claims

import (
	"path"
	"strings"

	"github.com/rattlery/core/internal/hook"
)

func init() { //nolint:gochecknoinits // shares three readers without making them public API
	hook.ReadAntt, hook.LibraryNames, hook.RustCode = readAntt, libraryNames, rustBare
}

// withoutPreamble blanks what the compiler drops from a .rs file before it reads it, which is a byte
// order mark and a #! line that opens no attribute.
func withoutPreamble(file, text string) string {
	if path.Ext(file) != extRust {
		return text
	}

	out := []byte(text)
	start := 0

	if mark := string(rune(byteOrderMark)); strings.HasPrefix(text, mark) {
		start = len(mark)
		fill(out[:start], ' ')
	}

	if rest, found := strings.CutPrefix(text[start:], "#!"); found && !opensAttribute(rest) {
		line, _, _ := strings.Cut(text[start:], "\n")
		fill(out[start:start+len(line)], ' ')
	}

	return string(out)
}

// opensAttribute tells whether a [ is the next token.
func opensAttribute(rest string) bool {
	for pos := 0; pos < len(rest); {
		switch {
		case rustSpace(rest[pos]):
			pos++
		case strings.HasPrefix(rest[pos:], "//") || strings.HasPrefix(rest[pos:], "/*"):
			size, _ := rustUnit(rest, pos)
			pos += size
		default:
			return rest[pos] == '['
		}
	}

	return false
}

// rustBare blanks the comments and literals of Rust source and keeps every offset.
func rustBare(text string) string {
	out := []byte(text)

	for pos := 0; pos < len(text); {
		size, hidden := rustUnit(text, pos)
		end := min(pos+size, len(text))

		if hidden {
			fill(out[pos:end], ' ')
		}

		pos = end
	}

	return string(out)
}
