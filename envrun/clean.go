package envrun

import (
	"bytes"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// mark starts every line of output, so no line is a CI workflow command.
	mark = "| "
	// GitHub reads this command anywhere in a line.
	ciCommand, brokenCommand = "##[", "## ["
)

// cleaner makes what a container prints safe for a terminal and a CI log.
type cleaner struct {
	to             io.Writer
	part           []byte
	hashes         int
	inLine, wasCar bool
}

func newCleaner(to io.Writer) *cleaner {
	return &cleaner{to: to, part: nil, hashes: 0, inLine: false, wasCar: false}
}

func (c *cleaner) Write(data []byte) (int, error) {
	text := append(c.part, data...) //nolint:gocritic // part is replaced below
	c.part = nil
	out := make([]byte, 0, len(text)+len(mark))

	for len(text) > 0 {
		if !utf8.FullRune(text) {
			c.part = bytes.Clone(text)

			break
		}

		char, size := utf8.DecodeRune(text)
		text = text[size:]
		out = c.add(out, char)
	}

	_, _ = c.to.Write(out) //nolint:errcheck // a reader that is gone does not stop the run

	return len(data), nil
}

func (c *cleaner) add(out []byte, char rune) []byte {
	afterCar := c.wasCar
	c.wasCar = char == '\r'

	switch {
	case char == '\n' && afterCar, char != '\r' && hidden(char):
		return out
	case char == '\r':
		char = '\n'
	default:
	}

	if !c.inLine {
		out = append(out, mark...)
		c.hashes = 0
	}

	if char == '[' && c.hashes >= strings.Count(ciCommand, "#") {
		out = append(out, ' ')
	}

	if char == '#' {
		c.hashes++
	} else {
		c.hashes = 0
	}

	c.inLine = char != '\n'

	return utf8.AppendRune(out, char)
}

// end closes the last line.
func (c *cleaner) end() {
	if len(c.part) > 0 {
		c.part = nil
		_, _ = c.Write([]byte(string(utf8.RuneError))) //nolint:errcheck // never fails
	}

	if c.inLine {
		_, _ = c.Write([]byte("\n")) //nolint:errcheck // never fails
	}
}

func hidden(char rune) bool {
	return char != '\t' && char != '\n' &&
		(unicode.IsControl(char) || unicode.In(char, unicode.Cf, unicode.Zl, unicode.Zp))
}

// tidy cleans a detail, which also names files of the package.
func tidy(detail string) string {
	lines := strings.Split(detail, "\n")

	for place, line := range lines {
		line = strings.Map(func(char rune) rune {
			if hidden(char) {
				return -1
			}

			return char
		}, line)
		line = strings.ReplaceAll(line, ciCommand, brokenCommand)

		if place > 0 && !strings.HasPrefix(line, mark) {
			line = mark + line
		}

		lines[place] = line
	}

	return strings.Join(lines, "\n")
}
