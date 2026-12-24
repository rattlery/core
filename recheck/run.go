package recheck

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"unicode/utf8"
)

var ErrReport = errors.New("recheck: bad antt report")

type Status struct {
	Name   string `json:"name"`
	Status string `json:"status"`

	Says      string `json:"-"`
	Scope     string `json:"-"`
	Covers    string `json:"-"`
	Statement string `json:"-"`
	// ownName is Plan.OwnName, and uncovered is Plan.Uncovered where Covers is the whole library.
	ownName   string
	uncovered string
}

type Runner interface {
	Run(ctx context.Context, dir string) ([]Status, error)
}

const (
	highSurrogate = 0xd800
	lowSurrogate  = 0xdc00
	lastSurrogate = 0xdfff
	escapeLen     = 6
	escapeHead    = 2
	hexDigits     = 4

	keyDeclarations = "declarations"
	keyStatus       = "status"
)

func reportErr(why string) error {
	return fmt.Errorf("%w: %s", ErrReport, why)
}

// ParseReport reads the declarations of an antt report. A key that matches only when case is
// ignored, a repeated key, a name declared twice and a report over MaxReport are errors.
func ParseReport(raw []byte) ([]Status, error) {
	if len(raw) > MaxReport {
		return nil, reportErr("report too large")
	}

	err := scan(raw)
	if err != nil {
		return nil, err
	}

	dec := json.NewDecoder(bytes.NewReader(raw))

	decls, found, err := readReport(dec)
	if err != nil {
		return nil, err
	}

	if dec.Decode(&struct{}{}) != io.EOF {
		return nil, reportErr("more than one value")
	}

	if !found {
		return nil, reportErr("no declarations")
	}

	return decls, nil
}

func readReport(dec *json.Decoder) ([]Status, bool, error) {
	err := delim(dec, '{')
	if err != nil {
		return nil, false, err
	}

	var decls []Status

	found := false

	for dec.More() {
		key, keyErr := keyOf(dec)
		if keyErr != nil {
			return nil, false, keyErr
		}

		switch {
		case key == keyDeclarations && !found:
			found = true
			decls, err = readDeclarations(dec)
		case key == keyDeclarations:
			err = reportErr("repeated declarations")
		case equalASCIIFold(key, keyDeclarations):
			err = reportErr("key " + key)
		default:
			err = skip(dec)
		}

		if err != nil {
			return nil, false, err
		}
	}

	return decls, found, delim(dec, '}')
}

func delim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()

	got, ok := tok.(json.Delim)
	if err != nil || !ok || got != want {
		return reportErr("unexpected value")
	}

	return nil
}

func keyOf(dec *json.Decoder) (string, error) {
	tok, err := dec.Token()

	key, ok := tok.(string)
	if err != nil || !ok {
		return "", reportErr("bad key")
	}

	return key, nil
}

func skip(dec *json.Decoder) error {
	var raw json.RawMessage

	err := dec.Decode(&raw)
	if err != nil {
		return reportErr(err.Error())
	}

	return nil
}

func readDeclarations(dec *json.Decoder) ([]Status, error) {
	err := delim(dec, '[')
	if err != nil {
		return nil, err
	}

	out := []Status{}
	seen := map[string]bool{}

	for dec.More() {
		stat, declErr := readDeclaration(dec)
		if declErr != nil {
			return nil, declErr
		}

		if seen[stat.Name] {
			return nil, fmt.Errorf("%w: %w: %q declared twice", ErrReport, ErrDuplicate, stat.Name)
		}

		seen[stat.Name] = true
		out = append(out, stat)
	}

	err = delim(dec, ']')
	if err != nil {
		return nil, err
	}

	return out, nil
}

type declaration struct{ name, status *string }

func (d *declaration) field(dec *json.Decoder, key string) error {
	var target **string

	switch key {
	case keyName:
		target = &d.name
	case keyStatus:
		target = &d.status
	default:
		if equalASCIIFold(key, keyName) || equalASCIIFold(key, keyStatus) {
			return reportErr("key " + key)
		}

		return skip(dec)
	}

	if *target != nil {
		return reportErr("repeated " + key)
	}

	var text *string

	err := dec.Decode(&text)
	if err != nil || text == nil {
		return reportErr(key + " is not a string")
	}

	*target = text

	return nil
}

func readDeclaration(dec *json.Decoder) (Status, error) {
	err := delim(dec, '{')
	if err != nil {
		return Status{}, err
	}

	var decl declaration

	for dec.More() {
		key, keyErr := keyOf(dec)
		if keyErr != nil {
			return Status{}, keyErr
		}

		err = decl.field(dec, key)
		if err != nil {
			return Status{}, err
		}
	}

	err = delim(dec, '}')
	if err != nil {
		return Status{}, err
	}

	if decl.name == nil || decl.status == nil || !wellFormed(*decl.name) ||
		!wellFormed(*decl.status) {
		return Status{}, reportErr("bad name or status")
	}

	return Status{
		Name: *decl.name, Status: *decl.status, Says: "", Scope: "", Covers: "", Statement: "",
		ownName: "", uncovered: "",
	}, nil
}

func wellFormed(text string) bool {
	for _, r := range text {
		if r == utf8.RuneError {
			return false
		}
	}

	return text != ""
}

func equalASCIIFold(left, right string) bool {
	if len(left) != len(right) {
		return false
	}

	for i := range len(left) {
		if lowerASCII(left[i]) != lowerASCII(right[i]) {
			return false
		}
	}

	return true
}

func lowerASCII(char byte) byte {
	if char >= 'A' && char <= 'Z' {
		return char + 'a' - 'A'
	}

	return char
}

type scanner struct {
	depth    int
	inString bool
}

func (s *scanner) step(raw []byte, pos int) (int, error) {
	char := raw[pos]

	if s.inString {
		switch char {
		case '"':
			s.inString = false
		case '\\':
			return escape(raw, pos)
		default:
		}

		return 0, nil
	}

	switch char {
	case '"':
		s.inString = true
	case '{', '[':
		s.depth++
		if s.depth > MaxDepth {
			return 0, reportErr("nested too deep")
		}
	case '}', ']':
		s.depth--
	default:
	}

	return 0, nil
}

func scan(raw []byte) error {
	if !utf8.Valid(raw) {
		return reportErr("not UTF-8")
	}

	var state scanner

	for pos := 0; pos < len(raw); pos++ {
		skipped, err := state.step(raw, pos)
		if err != nil {
			return err
		}

		pos += skipped
	}

	return nil
}

func escape(raw []byte, pos int) (int, error) {
	if pos+1 >= len(raw) || raw[pos+1] != 'u' {
		return 1, nil
	}

	code, ok := hex4(raw, pos+escapeHead)

	switch {
	case !ok || code < highSurrogate || code > lastSurrogate:
		return escapeLen - 1, nil
	case code >= lowSurrogate || !lowFollows(raw, pos+escapeLen):
		return 0, reportErr("lone surrogate")
	}

	return 2*escapeLen - 1, nil
}

func lowFollows(raw []byte, pos int) bool {
	next, ok := hex4(raw, pos+escapeHead)

	return ok && bytes.HasPrefix(raw[pos:], []byte("\\u")) &&
		next >= lowSurrogate && next <= lastSurrogate
}

func hex4(raw []byte, start int) (int, bool) {
	if start+hexDigits > len(raw) {
		return 0, false
	}

	code, err := strconv.ParseUint(string(raw[start:start+hexDigits]), 16, 16)
	if err != nil {
		return 0, false
	}

	return int(code), true
}
