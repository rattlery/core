// Package recheck holds the rules that decide a re-check verdict, so anyone can reproduce one.
package recheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/rattlery/core/canon"
	"github.com/rattlery/core/manifest"
)

const (
	KindVerdict = "recheck"

	Method = 2

	MaxLine    = canon.MaxInput
	TimeLayout = "2006-01-02T15:04:05Z"
	minYear    = 1970

	keyKind      = "kind"
	keyName      = "name"
	keyProved    = "proved"
	keyVersion   = "version"
	keySHA       = "sha256"
	keyCompiler  = "compiler_hash"
	keyToolchain = "toolchain_hash"
)

var (
	ErrVerdict = errors.New("recheck: bad verdict")
	ErrBody    = errors.New("recheck: bad body")
)

type Property struct {
	Name   string `json:"name"`
	Proved bool   `json:"proved"`
}

//nolint:tagliatelle // the verdict wire format is snake_case
type Verdict struct {
	Kind          string     `json:"kind"`
	Name          string     `json:"name"`
	Version       string     `json:"version"`
	SHA256        string     `json:"sha256"`
	CompilerHash  string     `json:"compiler_hash"`
	ToolchainHash string     `json:"toolchain_hash"`
	Time          string     `json:"time"`
	Properties    []Property `json:"properties"`
	Method        int        `json:"method"`
}

func str(text string) canon.Value {
	return canon.Value{Kind: canon.String, Text: text} //nolint:exhaustruct_v5 // scalar value
}

func num(number uint64) canon.Value {
	return canon.Value{Kind: canon.Number, Number: number} //nolint:exhaustruct_v5 // scalar value
}

func obj(members map[string]canon.Value) canon.Value {
	out := canon.Value{Kind: canon.Object} //nolint:exhaustruct_v5 // object value

	for key, value := range members {
		out.Members = append(out.Members, canon.Member{Key: key, Value: value})
	}

	return out
}

func (v *Verdict) Encode() ([]byte, error) {
	err := v.validate()
	if err != nil {
		return nil, err
	}

	method := uint64(v.Method) //nolint:gosec // validated non-negative

	items := make([]canon.Value, 0, len(v.Properties))
	for _, prop := range v.Properties {
		items = append(items, obj(map[string]canon.Value{
			keyName:   str(prop.Name),
			keyProved: {Kind: canon.Bool, Flag: prop.Proved}, //nolint:exhaustruct_v5 // bool value
		}))
	}

	line, err := canon.Encode(obj(map[string]canon.Value{
		keyKind:      str(v.Kind),
		keyName:      str(v.Name),
		keyVersion:   str(v.Version),
		keySHA:       str(v.SHA256),
		keyCompiler:  str(v.CompilerHash),
		keyToolchain: str(v.ToolchainHash),
		"time":       str(v.Time),
		"method":     num(method),
		"properties": {Kind: canon.Array, Items: items}, //nolint:exhaustruct_v5 // array value
	}), MaxLine)
	if err != nil {
		return nil, fmt.Errorf("recheck: encode verdict: %w", err)
	}

	return line, nil
}

func (v *Verdict) validate() error {
	if v.Kind != KindVerdict || v.Method < 0 {
		return fmt.Errorf("%w: kind or method", ErrVerdict)
	}

	_, _, nameErr := manifest.ParseName(v.Name)
	if nameErr != nil || !manifest.ValidVersion(v.Version) {
		return fmt.Errorf("%w: name or version", ErrVerdict)
	}

	return v.validateStamps()
}

func (v *Verdict) validateStamps() error {
	for _, hash := range []string{v.SHA256, v.CompilerHash, v.ToolchainHash} {
		_, hashErr := manifest.ParseHash(hash)
		if hashErr != nil {
			return fmt.Errorf("%w: hash %q", ErrVerdict, hash)
		}
	}

	at, timeErr := time.Parse(TimeLayout, v.Time)
	if timeErr != nil || at.Format(TimeLayout) != v.Time || at.Year() < minYear {
		return fmt.Errorf("%w: time", ErrVerdict)
	}

	return v.validateProperties()
}

func (v *Verdict) validateProperties() error {
	if len(v.Properties) > MaxClaims {
		return fmt.Errorf("%w: more than %d properties", ErrVerdict, MaxClaims)
	}

	seen := make(map[string]bool, len(v.Properties))

	for _, prop := range v.Properties {
		if !nameOK(prop.Name) || seen[prop.Name] {
			return fmt.Errorf("%w: property name", ErrVerdict)
		}

		seen[prop.Name] = true
	}

	return nil
}

func ParseVerdict(line []byte) (Verdict, error) {
	var verdict Verdict

	if len(line) > MaxLine {
		return Verdict{}, fmt.Errorf("%w: too long", ErrBody)
	}

	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()

	err := dec.Decode(&verdict)
	if err != nil {
		return Verdict{}, fmt.Errorf("%w: %w", ErrBody, err)
	}

	if dec.Decode(&struct{}{}) != io.EOF {
		return Verdict{}, fmt.Errorf("%w: more than one value", ErrBody)
	}

	again, err := verdict.Encode()
	if err != nil {
		return Verdict{}, err
	}

	if !bytes.Equal(again, line) {
		return Verdict{}, fmt.Errorf("%w: not canonical", ErrVerdict)
	}

	return verdict, nil
}
