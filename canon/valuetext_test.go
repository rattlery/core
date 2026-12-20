package canon_test

import (
	"strconv"
	"testing"

	"github.com/rattlery/core/canon"
)

type valueReader struct {
	tb   testing.TB
	text string
	pos  int
}

func textValue(tb testing.TB, text string) canon.Value {
	tb.Helper()

	r := &valueReader{tb: tb, text: text, pos: 0}

	return r.value()
}

func (r *valueReader) skip() {
	for r.pos < len(r.text) && r.text[r.pos] == ' ' {
		r.pos++
	}
}

func (r *valueReader) take(prefix string) bool {
	if len(r.text)-r.pos >= len(prefix) && r.text[r.pos:r.pos+len(prefix)] == prefix {
		r.pos += len(prefix)

		return true
	}

	return false
}

func (r *valueReader) value() canon.Value {
	r.tb.Helper()
	r.skip()

	switch {
	case r.take("@invalid"):
		return newValue(0)
	case r.take("true"):
		val := newValue(canon.Bool)
		val.Flag = true

		return val
	case r.take("false"):
		return newValue(canon.Bool)
	case r.take("{"):
		return r.object()
	case r.take("["):
		return r.array()
	case r.take(`"`):
		val := newValue(canon.String)
		val.Text = r.str()

		return val
	}

	return r.number()
}

func (r *valueReader) number() canon.Value {
	r.tb.Helper()

	start := r.pos
	for r.pos < len(r.text) && r.text[r.pos] >= '0' && r.text[r.pos] <= '9' {
		r.pos++
	}

	num, err := strconv.ParseUint(r.text[start:r.pos], 10, 64)
	if err != nil {
		r.tb.Fatalf("bad value text %q: %val", r.text, err)
	}

	val := newValue(canon.Number)
	val.Number = num

	return val
}

func (r *valueReader) array() canon.Value {
	r.tb.Helper()

	val := newValue(canon.Array)

	r.skip()

	if r.take("]") {
		return val
	}

	for {
		val.Items = append(val.Items, r.value())
		r.skip()

		if r.take("]") {
			return val
		}

		if !r.take(",") {
			r.tb.Fatalf("bad array text %q", r.text)
		}
	}
}

func (r *valueReader) object() canon.Value {
	r.tb.Helper()

	val := newValue(canon.Object)

	r.skip()

	if r.take("}") {
		return val
	}

	for {
		r.skip()

		if !r.take(`"`) {
			r.tb.Fatalf("bad key text %q", r.text)
		}

		key := r.str()

		r.skip()

		if !r.take(":") {
			r.tb.Fatalf("bad member text %q", r.text)
		}

		val.Members = append(val.Members, canon.Member{Key: key, Value: r.value()})
		r.skip()

		if r.take("}") {
			return val
		}

		if !r.take(",") {
			r.tb.Fatalf("bad object text %q", r.text)
		}
	}
}

func (r *valueReader) str() string {
	r.tb.Helper()

	var out []byte

	for r.pos < len(r.text) {
		char := r.text[r.pos]
		r.pos++

		switch char {
		case '"':
			return string(out)
		case '\\':
			out = append(out, r.escape())
		default:
			out = append(out, char)
		}
	}

	r.tb.Fatalf("unterminated string in %q", r.text)

	return ""
}

func (r *valueReader) escape() byte {
	r.tb.Helper()

	kind := r.text[r.pos]
	r.pos++

	if kind == 'x' || kind == 'u' {
		width := 2
		if kind == 'u' {
			width = 4
		}

		num, err := strconv.ParseUint(r.text[r.pos:r.pos+width], 16, 8)
		if err != nil {
			r.tb.Fatalf("bad escape in %q", r.text)
		}

		r.pos += width

		return byte(num)
	}

	switch kind {
	case 'n':
		return '\n'
	case 't':
		return '\t'
	}

	return kind
}
