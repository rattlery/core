package envfile

import "bytes"

// plainer turns JSON with comments and trailing commas into JSON.
type plainer struct {
	out []byte
	// comma is where a comma that may be a trailing one stands in out, or -1.
	comma int
	last  byte
}

func standard(data []byte) ([]byte, bool) {
	text := &plainer{out: make([]byte, 0, len(data)), comma: -1, last: 0}

	for len(data) > 0 {
		size, ok := text.take(data)
		if !ok {
			return nil, false
		}

		data = data[size:]
	}

	return text.out, true
}

// take moves what data starts with to the output and gives its length.
func (p *plainer) take(data []byte) (int, bool) {
	switch data[0] {
	case '/':
		p.out = append(p.out, ' ')

		return comment(data)
	case ' ', '\t', '\r', '\n':
		p.out = append(p.out, data[0])

		return 1, true
	case '}', ']':
		if p.comma >= 0 {
			p.out[p.comma] = ' '
		}
	default:
	}

	p.token(data[0])

	size := 1
	if data[0] == '"' {
		size = quoted(data)
	}

	p.out = append(p.out, data[:size]...)

	return size, true
}

func (p *plainer) token(char byte) {
	p.comma = -1

	if char == ',' && p.last != '{' && p.last != '[' && p.last != ',' {
		p.comma = len(p.out)
	}

	p.last = char
}

func comment(data []byte) (int, bool) {
	switch {
	case bytes.HasPrefix(data, []byte("//")):
		// The devcontainer readers end such a comment at a CR too.
		end := bytes.IndexAny(data, "\r\n")
		if end < 0 {
			end = len(data)
		}

		return end, true
	case bytes.HasPrefix(data, []byte("/*")):
		end := bytes.Index(data[2:], []byte("*/"))

		return end + len("/**/"), end >= 0
	default:
		return 0, false
	}
}

// quoted is the length of the string that data starts with, or of data when it does not end.
func quoted(data []byte) int {
	for place := 1; place < len(data); place++ {
		switch data[place] {
		case '\\':
			place++
		case '"':
			return place + 1
		default:
		}
	}

	return len(data)
}
