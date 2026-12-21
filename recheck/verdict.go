// Package recheck holds the rules that decide a re-check verdict, so anyone can reproduce one.
package recheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/rattlery/core/canon"
	"github.com/rattlery/core/manifest"
)

const (
	KindVerdict = "recheck"

	maxLine = 1 << 16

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
	if v.Method < 0 {
		return nil, fmt.Errorf("%w: method", ErrVerdict)
	}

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
		"method":     num(uint64(v.Method)),
		"properties": {Kind: canon.Array, Items: items}, //nolint:exhaustruct_v5 // array value
	}), maxLine)
	if err != nil {
		return nil, fmt.Errorf("recheck: encode verdict: %w", err)
	}

	return line, nil
}

func ParseVerdict(line []byte) (Verdict, error) {
	var verdict Verdict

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
	if err != nil || !bytes.Equal(again, line) {
		return Verdict{}, fmt.Errorf("%w: not canonical", ErrVerdict)
	}

	if verdict.Kind != KindVerdict {
		return Verdict{}, fmt.Errorf("%w: kind", ErrVerdict)
	}

	for _, hash := range []string{verdict.SHA256, verdict.CompilerHash, verdict.ToolchainHash} {
		_, hashErr := manifest.ParseHash(hash)
		if hashErr != nil {
			return Verdict{}, fmt.Errorf("%w: hash %q", ErrVerdict, hash)
		}
	}

	return verdict, nil
}
