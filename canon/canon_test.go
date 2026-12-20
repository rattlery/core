package canon_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/canon"
)

const (
	escapeCode = "ESCAPE"
	notCanon   = "not a canon error"
	tooLarge   = "TOO_LARGE"
	refuseLine = "refuse"
)

func newValue(kind canon.Kind) canon.Value {
	return canon.Value{Kind: kind, Members: nil, Items: nil, Text: "", Flag: false, Number: 0}
}

func asCode(err error) string {
	var ce *canon.Error
	if !errors.As(err, &ce) {
		return notCanon
	}

	return ce.Code
}

func input(tb testing.TB, name string) []byte {
	tb.Helper()

	if rest, ok := strings.CutPrefix(name, "repeat:"); ok {
		hexByte, count, _ := strings.Cut(rest, ":")

		unit, err := hex.DecodeString(hexByte)
		if err != nil {
			tb.Fatal(err)
		}

		n, err := strconv.Atoi(count)
		if err != nil {
			tb.Fatal(err)
		}

		return bytes.Repeat(unit, n)
	}

	dir, file, _ := strings.Cut(name, "/")

	return []byte(readInput(tb, dir, file))
}

func TestParseValid(t *testing.T) {
	t.Parallel()

	for _, name := range jsonNames(t, "valid") {
		data := []byte(readInput(t, "valid", name))

		val, err := canon.Parse(data, canon.MaxInput)
		if err != nil {
			t.Errorf("%s: %v", name, err)

			continue
		}

		out, err := canon.Encode(val, canon.MaxInput)
		if err != nil || !bytes.Equal(out, data) {
			t.Errorf("%s: round trip gave %q, %v", name, out, err)
		}
	}
}

func TestParseRefuse(t *testing.T) {
	t.Parallel()

	for _, item := range readRefusals(t) {
		name := item.file
		if !strings.HasPrefix(name, "repeat:") {
			name = "refuse/" + name
		}

		val, err := canon.Parse(input(t, name), canon.MaxInput)
		if got := asCode(err); got != item.code {
			t.Errorf("%s: got %s, want %s", item.file, got, item.code)
		}

		if err != nil && val.Kind != 0 {
			t.Errorf("%s: value returned with an error", item.file)
		}
	}
}

func TestCapVectors(t *testing.T) {
	t.Parallel()

	for _, cols := range tsvLines(t, "caps.tsv") {
		limit, err := strconv.Atoi(cols[1])
		if err != nil {
			t.Fatal(err)
		}

		_, err = canon.Parse(input(t, cols[0]), limit)

		got := "ok"
		if err != nil {
			got = asCode(err)
		}

		if got != cols[2] {
			t.Errorf("%s at %d: got %s, want %s", cols[0], limit, got, cols[2])
		}
	}
}

func TestEncodeVectors(t *testing.T) {
	t.Parallel()

	for _, cols := range tsvLines(t, "encode.tsv") {
		limit, err := strconv.Atoi(cols[0])
		if err != nil {
			t.Fatal(err)
		}

		val := textValue(t, cols[1])
		out, err := canon.Encode(val, limit)

		if want, ok := strings.CutPrefix(cols[2], "="); ok {
			if err != nil || string(out) != want {
				t.Errorf("%s: got %q, %v, want %q", cols[1], out, err, want)
			}

			continue
		}

		if got := asCode(err); got != cols[2] || out != nil {
			t.Errorf("%s: got %s and %q, want %s", cols[1], got, out, cols[2])
		}
	}
}

func TestBase64Codec(t *testing.T) {
	t.Parallel()

	for _, cols := range tsvLines(t, "base64.tsv") {
		switch cols[0] {
		case "ok":
			checkBase64OK(t, cols[1], cols[2])
		case refuseLine:
			checkBase64Refused(t, cols[1])
		default:
			t.Errorf("unknown line kind %q", cols[0])
		}
	}
}

func checkBase64OK(t *testing.T, rawHex, text string) {
	t.Helper()

	raw, err := hex.DecodeString(rawHex)
	if err != nil {
		t.Fatal(err)
	}

	got, err := canon.DecodeBase64(text)
	if err != nil || !bytes.Equal(got, raw) || got == nil {
		t.Errorf("decode %q: got %x, %v", text, got, err)
	}

	if encoded := canon.EncodeBase64(raw); encoded != text {
		t.Errorf("encode %x: got %q", raw, encoded)
	}
}

func checkBase64Refused(t *testing.T, textHex string) {
	t.Helper()

	text, err := hex.DecodeString(textHex)
	if err != nil {
		t.Fatal(err)
	}

	got, err := canon.DecodeBase64(string(text))
	if code := asCode(err); code != "BASE64" || got != nil {
		t.Errorf("%q: got %q and %x", text, code, got)
	}
}

func TestParseShape(t *testing.T) {
	t.Parallel()

	val, err := canon.Parse([]byte(`{"a":[],"b":{},"c":true}`), canon.MaxInput)
	if err != nil || val.Kind != canon.Object || len(val.Members) != 3 {
		t.Fatalf("got %+v, %v", val, err)
	}

	if a := val.Members[0].Value; a.Kind != canon.Array || a.Items != nil {
		t.Errorf("empty array: %+v", a)
	}

	if obj := val.Members[1].Value; obj.Kind != canon.Object || obj.Members != nil {
		t.Errorf("empty object: %+v", obj)
	}

	if c := val.Members[2].Value; c.Kind != canon.Bool || !c.Flag {
		t.Errorf("bool: %+v", c)
	}
}

func TestEncodeIgnoresOtherFields(t *testing.T) {
	t.Parallel()

	val := newValue(canon.Number)
	val.Number = 7
	val.Text = "x"
	val.Flag = true
	val.Items = []canon.Value{newValue(canon.Bool)}

	out, err := canon.Encode(val, canon.MaxInput)
	if err != nil || string(out) != "7" {
		t.Errorf("got %q, %v", out, err)
	}
}

func TestEncodeCapAboveMaxInput(t *testing.T) {
	t.Parallel()

	val := newValue(canon.String)
	val.Text = strings.Repeat("a", canon.MaxInput)

	out, err := canon.Encode(val, canon.MaxInput+10)
	if asCode(err) != tooLarge || out != nil {
		t.Errorf("got %d bytes, %v", len(out), err)
	}
}

func TestErrorText(t *testing.T) {
	t.Parallel()

	var err error = &canon.Error{Code: "SYNTAX"}
	if err.Error() == "" {
		t.Error("empty error text")
	}
}

func nestedObjects(depth int) canon.Value {
	val := newValue(canon.Object)
	for range depth - 1 {
		outer := newValue(canon.Object)
		outer.Members = []canon.Member{{Key: "a", Value: val}}
		val = outer
	}

	return val
}

func TestEncodeObjectDepth(t *testing.T) {
	t.Parallel()

	_, err := canon.Encode(nestedObjects(canon.MaxDepth), canon.MaxInput)
	if err != nil {
		t.Fatalf("depth %d: %v", canon.MaxDepth, err)
	}

	_, err = canon.Encode(nestedObjects(canon.MaxDepth+1), canon.MaxInput)
	if got := asCode(err); got != "DEPTH" {
		t.Fatalf("depth %d: got %q, want DEPTH", canon.MaxDepth+1, got)
	}
}

func TestStringKeepsSpace(t *testing.T) {
	t.Parallel()

	val := newValue(canon.String)
	val.Text = "a b"

	out, err := canon.Encode(val, canon.MaxInput)
	if err != nil || string(out) != "\"a b\"" {
		t.Fatalf("encode: %q, %v", out, err)
	}

	got, err := canon.Parse([]byte("\"a b\""), canon.MaxInput)
	if err != nil || got.Text != "a b" {
		t.Fatalf("parse: %q, %v", got.Text, err)
	}
}

func TestParseNestedArrayLength(t *testing.T) {
	t.Parallel()

	got, err := canon.Parse([]byte("[1,[2,3]]"), canon.MaxInput)
	if err != nil {
		t.Fatal(err)
	}

	if len(got.Items) != 2 || len(got.Items[1].Items) != 2 {
		t.Fatalf("lengths %d and %d, want 2 and 2", len(got.Items), len(got.Items[1].Items))
	}
}

func TestWordFollowedByLetter(t *testing.T) {
	t.Parallel()

	for _, text := range []string{"truez", "trueA", "trueZ"} {
		_, err := canon.Parse([]byte(text), canon.MaxInput)
		if got := asCode(err); got != "SYNTAX" {
			t.Errorf("%s: got %q, want SYNTAX", text, got)
		}
	}
}

func TestParseUnicodeEscapes(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		`"\u001A"`: escapeCode,
		`"\u0020"`: escapeCode,
		`"\u0041"`: escapeCode,
		`"\uDA00"`: "SURROGATE",
		`"\uDF00"`: "SURROGATE",
		`"\u001f"`: "",
	}

	for text, want := range cases {
		got, err := canon.Parse([]byte(text), canon.MaxInput)

		code := ""
		if err != nil {
			code = asCode(err)
		}

		if code != want {
			t.Errorf("%s: got %q, want %q", text, code, want)
		}

		if want == "" && got.Text != "\x1f" {
			t.Errorf("%s: text %q", text, got.Text)
		}
	}
}
