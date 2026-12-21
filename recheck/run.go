package recheck

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

var ErrReport = errors.New("recheck: bad antt report")

type Status struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

type Runner interface {
	Run(ctx context.Context, dir string) ([]Status, error)
}

const (
	keyDeclarations = "declarations"
	keyStatus       = "status"
)

func reportErr(why string) error {
	return fmt.Errorf("%w: %s", ErrReport, why)
}

// ParseReport reads the declarations of an antt report. A key that matches only when case is
// ignored, a repeated key and a name declared twice are errors.
func ParseReport(raw []byte) ([]Status, error) {
	if !utf8.Valid(raw) {
		return nil, reportErr("not UTF-8")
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
		case strings.EqualFold(key, keyDeclarations):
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
		if strings.EqualFold(key, keyName) || strings.EqualFold(key, keyStatus) {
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

	return Status{Name: *decl.name, Status: *decl.status}, nil
}

func wellFormed(text string) bool {
	for _, r := range text {
		if r == utf8.RuneError {
			return false
		}
	}

	return text != ""
}
