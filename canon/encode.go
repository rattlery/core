package canon

import (
	"slices"
	"strings"
	"unicode/utf8"
)

const hexLower = "0123456789abcdef"

type encoder struct {
	buf   []byte
	limit int
}

//nolint:gocritic // the signature is the contract
func Encode(val Value, limit int) ([]byte, error) {
	enc := &encoder{buf: nil, limit: capFor(limit)}

	err := enc.value(&val, 0)
	if err != nil {
		return nil, err
	}

	return enc.buf, nil
}

func (e *encoder) put(text string) error {
	if len(e.buf)+len(text) > e.limit {
		return fail(codeTooLarge)
	}

	e.buf = append(e.buf, text...)

	return nil
}

func (e *encoder) value(val *Value, level int) error {
	switch val.Kind {
	case Object:
		return e.object(val.Members, level)
	case Array:
		return e.array(val.Items, level)
	case String:
		return e.str(val.Text)
	case Bool:
		if val.Flag {
			return e.put("true")
		}

		return e.put("false")
	case Number:
		return e.number(val.Number)
	}

	return fail(codeValue)
}

func (e *encoder) number(num uint64) error {
	if num > MaxNumber {
		return fail(codeNumberRange)
	}

	var digits [maxDigits]byte

	idx := len(digits)

	for {
		idx--
		digits[idx] = byte('0' + num%decimal)
		num /= decimal

		if num == 0 {
			break
		}
	}

	return e.put(string(digits[idx:]))
}

func (e *encoder) array(items []Value, level int) error {
	if level == MaxDepth {
		return fail(codeDepth)
	}

	err := e.put("[")

	for idx := 0; err == nil && idx < len(items); idx++ {
		if idx > 0 {
			err = e.put(",")
		}

		if err == nil {
			err = e.value(&items[idx], level+1)
		}
	}

	if err != nil {
		return err
	}

	return e.put("]")
}

func sortedMembers(members []Member) []*Member {
	ptrs := make([]*Member, len(members))
	for idx := range members {
		ptrs[idx] = &members[idx]
	}

	slices.SortStableFunc(ptrs, func(a, char *Member) int {
		return strings.Compare(a.Key, char.Key)
	})

	return ptrs
}

func (e *encoder) object(members []Member, level int) error {
	if level == MaxDepth {
		return fail(codeDepth)
	}

	sorted := sortedMembers(members)
	for idx := 1; idx < len(sorted); idx++ {
		if sorted[idx].Key == sorted[idx-1].Key {
			return fail(codeDupKey)
		}
	}

	err := e.put("{")

	for idx := 0; err == nil && idx < len(sorted); idx++ {
		if idx > 0 {
			err = e.put(",")
		}

		if err == nil {
			err = e.member(sorted[idx], level)
		}
	}

	if err != nil {
		return err
	}

	return e.put("}")
}

func (e *encoder) member(mem *Member, level int) error {
	err := e.str(mem.Key)
	if err != nil {
		return err
	}

	err = e.put(":")
	if err != nil {
		return err
	}

	return e.value(&mem.Value, level+1)
}

func (e *encoder) str(text string) error {
	if !utf8.ValidString(text) {
		return fail(codeBadUTF8)
	}

	if strings.IndexByte(text, 0) >= 0 {
		return fail(codeNUL)
	}

	err := e.put("\"")

	for idx := 0; err == nil && idx < len(text); idx++ {
		err = e.put(escaped(text, idx))
	}

	if err != nil {
		return err
	}

	return e.put("\"")
}

func escaped(text string, idx int) string {
	switch char := text[idx]; {
	case char == '"':
		return "\\\""
	case char == '\\':
		return "\\\\"
	case char == '\b':
		return "\\b"
	case char == '\t':
		return "\\t"
	case char == '\n':
		return "\\n"
	case char == '\f':
		return "\\f"
	case char == '\r':
		return "\\r"
	case char < firstEscape:
		return "\\u00" + string([]byte{hexLower[char>>4], hexLower[char&0xf]})
	}

	return text[idx : idx+1]
}
