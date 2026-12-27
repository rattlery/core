package claims

import "github.com/rattlery/core/internal/hook"

func init() { //nolint:gochecknoinits // shares three readers without making them public API
	hook.ReadAntt, hook.LibraryNames, hook.RustCode = readAntt, libraryNames, rustBare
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
