package claims

import (
	"slices"
	"strings"
)

// The states and steps of close_brace in Rattle's antt_text.rt.
type anttMode int

const (
	anttGap anttMode = iota
	anttWord
	anttString
	anttName
	anttLine
	anttBlock
)

// anttState holds how many more bytes the last step took.
type anttState struct {
	mode  anttMode
	outer int
	taken int
}

func (s anttState) code() bool { return s.mode == anttGap || s.mode == anttWord }

func (s anttState) comment() bool { return s.mode == anttLine || s.mode == anttBlock }

func (s anttState) stay(taken int) anttState {
	return anttState{mode: s.mode, outer: s.outer, taken: taken}
}

// step gives the state after the first byte of text.
func (s anttState) step(text string) anttState {
	switch {
	case s.mode == anttGap && strings.HasPrefix(text, "--"):
		return anttState{mode: anttLine, outer: 0, taken: 0}
	case s.mode == anttGap && anttLiteral(text) > 0:
		return anttState{mode: anttWord, outer: 0, taken: anttLiteral(text)}
	case s.code():
		return anttWordStep(text)
	case s.mode == anttBlock:
		return s.blockStep(text)
	default:
		return s.lineStep(text)
	}
}

func anttWordStep(text string) anttState {
	switch {
	case strings.HasPrefix(text, "{-"):
		return anttState{mode: anttBlock, outer: 0, taken: 1}
	case text[0] == '"':
		return anttState{mode: anttString, outer: 0, taken: 0}
	case strings.HasPrefix(text, "«"):
		return anttState{mode: anttName, outer: 0, taken: 1}
	case strings.HasPrefix(text, "⦃"), strings.HasPrefix(text, "⦄"):
		return anttState{mode: anttGap, outer: 0, taken: len("⦃") - 1}
	case strings.HasPrefix(text, ".b'"), strings.IndexByte(" \n(){}.;,@", text[0]) < 0:
		return anttState{mode: anttWord, outer: 0, taken: 0}
	default:
		return anttState{mode: anttGap, outer: 0, taken: 0}
	}
}

func (s anttState) blockStep(text string) anttState {
	switch {
	case strings.HasPrefix(text, "{-"):
		return anttState{mode: anttBlock, outer: s.outer + 1, taken: 1}
	case !strings.HasPrefix(text, "-}"):
		return s.stay(0)
	case s.outer == 0:
		return anttState{mode: anttGap, outer: 0, taken: 1}
	default:
		return anttState{mode: anttBlock, outer: s.outer - 1, taken: 1}
	}
}

func (s anttState) lineStep(text string) anttState {
	switch {
	case text[0] == '\n', s.mode == anttString && text[0] == '"':
		return anttState{mode: anttGap, outer: 0, taken: 0}
	case s.mode == anttString && text[0] == '\\' && !strings.HasPrefix(text[1:], "\n"):
		return s.stay(1)
	case s.mode == anttName && strings.HasPrefix(text, "»"):
		return anttState{mode: anttGap, outer: 0, taken: 1}
	default:
		return s.stay(0)
	}
}

// anttLiteral gives how many bytes follow the b of a byte literal, or 0 where there is none.
func anttLiteral(text string) int {
	quoted, found := strings.CutPrefix(text, "b'")
	body, escaped := strings.CutPrefix(quoted, "\\")

	if !found || body == "" {
		return 0
	}

	size, known := len("'x"), body[0] >= ' ' && body[0] <= '~' && body[0] != '\''
	if escaped {
		size, known = len("'\\n"), strings.IndexByte("\\\"'nrt0", body[0]) >= 0
	}

	if !known || !closesLiteral(body[1:]) {
		return 0
	}

	return size
}

func closesLiteral(text string) bool {
	rest, found := strings.CutPrefix(text, "'")

	return found && rest != "" && (strings.IndexByte(" \n(){}.;,@\"", rest[0]) >= 0 ||
		slices.ContainsFunc([]string{"«", "»", "⦃", "⦄"}, func(mark string) bool {
			return strings.HasPrefix(rest, mark)
		}))
}

// anttEnd gives the offset after the brace that closes the one at start, or -1.
func anttEnd(text string, start int) int {
	state, depth := anttState{mode: anttGap, outer: 0, taken: 0}, 1

	for pos := start + 1; pos < len(text); pos++ {
		if state.code() {
			depth += anttBrace(text[pos:])
		}

		if depth == 0 {
			return pos + 1
		}

		state = state.step(text[pos:])
		pos += state.taken
	}

	return -1
}

func anttBrace(text string) int {
	switch {
	case text[0] == '}':
		return -1
	case text[0] == '{' && !strings.HasPrefix(text, "{-"):
		return 1
	default:
		return 0
	}
}

func maskAntt(text string) string {
	code, _ := readAntt(text)

	return code
}

// readAntt gives a file twice, with every offset kept. The first holds only code: comments and
// strings are blank, and literals and escaped names are filled. The second has zero bytes for its
// comments and is as written elsewhere.
func readAntt(text string) (code, plain string) { //nolint:nonamedreturns // tells the two apart
	masked, shown := []byte(text), []byte(text)
	state := anttState{mode: anttGap, outer: 0, taken: 0}

	for pos := 0; pos < len(text); pos++ {
		next := state.step(text[pos:])
		end := min(pos+1+next.taken, len(text))

		switch {
		case state.comment() || next.comment():
			blankRange(masked, pos, end)
			fill(shown[pos:end], 0)
		case state.mode == anttString || next.mode == anttString:
			blankRange(masked, pos, end)
		case state.filled(next, text[pos]):
			fill(masked[pos:end], '_')
		default:
		}

		state = next
		pos = end - 1
	}

	return string(masked), string(shown)
}

// filled tells an escaped name and a literal that starts with b.
func (s anttState) filled(next anttState, char byte) bool {
	return s.mode == anttName || next.mode == anttName || next.taken > 0 && char == 'b'
}

func fill(text []byte, with byte) {
	for pos := range text {
		if text[pos] != '\n' {
			text[pos] = with
		}
	}
}
