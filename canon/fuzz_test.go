package canon_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/rattlery/core/canon"
)

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"a":[1,true,"x"],"b":{}}`))
	f.Add([]byte("[]"))

	f.Fuzz(func(t *testing.T, data []byte) {
		val, err := canon.Parse(data, canon.MaxInput)
		if err != nil {
			if asCode(err) == notCanon || val.Kind != 0 {
				t.Fatalf("bad refusal %v", err)
			}

			return
		}

		out, err := canon.Encode(val, canon.MaxInput)
		if err != nil || !bytes.Equal(out, data) {
			t.Fatalf("round trip gave %q, %v for %q", out, err, data)
		}
	})
}

func FuzzDecodeBase64(f *testing.F) {
	f.Add("Zm9v")
	f.Add("Zg==")

	f.Fuzz(func(t *testing.T, text string) {
		data, err := canon.DecodeBase64(text)
		if err != nil {
			if asCode(err) != "BASE64" || data != nil {
				t.Fatalf("bad refusal %v", err)
			}

			return
		}

		if canon.EncodeBase64(data) != text {
			t.Fatalf("round trip changed %q", text)
		}
	})
}

const (
	kindChoices = 6
	smallCount  = 4
	smallText   = 8
	numberBytes = 8
)

type valueSource struct {
	data []byte
}

func (s *valueSource) next() byte {
	if len(s.data) == 0 {
		return 0
	}

	char := s.data[0]
	s.data = s.data[1:]

	return char
}

func (s *valueSource) text() string {
	size := min(int(s.next()%smallText), len(s.data))
	out := string(s.data[:size])
	s.data = s.data[size:]

	return out
}

func (s *valueSource) value() canon.Value {
	kind := s.next() % kindChoices
	val := newValue(canon.Kind(kind))

	switch val.Kind {
	case canon.Object:
		for range s.next() % smallCount {
			val.Members = append(val.Members, canon.Member{Key: s.text(), Value: s.value()})
		}
	case canon.Array:
		for range s.next() % smallCount {
			val.Items = append(val.Items, s.value())
		}
	case canon.String:
		val.Text = s.text()
	case canon.Bool:
		val.Flag = s.next()%2 == 1
	case canon.Number:
		var raw [numberBytes]byte

		copy(raw[:], s.data)
		s.data = s.data[min(numberBytes, len(s.data)):]
		val.Number = binary.LittleEndian.Uint64(raw[:])
	default:
		val.Number = uint64(s.next())
	}

	return val
}

func FuzzEncode(f *testing.F) {
	f.Add([]byte{1, 2, 1, 'a', 5, 1, 0, 0, 0, 0, 0, 0, 0}, 100)
	f.Add([]byte{2, 3, 3, 2, 'h', 'i', 4, 1, 5}, 3)

	f.Fuzz(func(t *testing.T, data []byte, limit int) {
		source := &valueSource{data: data}
		val := source.value()

		out, err := canon.Encode(val, limit)
		if err != nil {
			if asCode(err) == notCanon || out != nil {
				t.Fatalf("bad refusal %v with %q", err, out)
			}

			return
		}

		if len(out) > max(limit, 0) {
			t.Fatalf("%d bytes over the cap %d", len(out), limit)
		}

		parsed, err := canon.Parse(out, limit)
		if err != nil {
			t.Fatalf("Parse refused %q: %v", out, err)
		}

		again, err := canon.Encode(parsed, limit)
		if err != nil || !bytes.Equal(again, out) {
			t.Fatalf("re-encode gave %q, %v for %q", again, err, out)
		}
	})
}
