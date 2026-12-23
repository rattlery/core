// Package move reads the log line that renames packages.
package move

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rattlery/core/manifest"
)

const kind = "move"

var ErrLine = errors.New("the move line is not valid")

// Line moves names from From to To. An empty From is every name without a host.
type Line struct { //nolint:govet // the field order is the contract
	From, To string
	Time     time.Time
}

type wire struct {
	From string `json:"from"`
	Kind string `json:"kind"`
	Time string `json:"time"`
	To   string `json:"to"`
}

// IsLine reports whether a log line is of the move kind, valid or not.
func IsLine(raw []byte) bool {
	var head struct {
		Kind string `json:"kind"`
	}

	return json.Unmarshal(raw, &head) == nil && head.Kind == kind
}

// Parse reads a move line strictly.
func Parse(raw []byte) (Line, error) {
	var got wire

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	err := dec.Decode(&got)
	if err != nil {
		return Line{}, fmt.Errorf("%w: %w", ErrLine, err)
	}

	at, err := time.Parse(time.RFC3339, got.Time)
	if err != nil || dec.More() || got.Kind != kind || !hostOK(got.To) {
		return Line{}, fmt.Errorf("%w: %s", ErrLine, raw)
	}

	return Line{From: got.From, To: got.To, Time: at}, nil
}

// Format writes the line that moves every name without a host under host.
func Format(host string, when time.Time) ([]byte, error) {
	if !hostOK(host) {
		return nil, fmt.Errorf("%w: %q is not a host", ErrLine, host)
	}

	line, err := json.Marshal(
		wire{From: "", Kind: kind, Time: when.UTC().Format(time.RFC3339), To: host},
	)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLine, err)
	}

	return line, nil
}

// Apply gives the name after the move. A name with a host stays, and so does every name
// when From is set, which is a kind of move this version does not know.
func (l Line) Apply(name string) string {
	owner, _, err := manifest.ParseName(name)
	if err != nil || l.From != "" || manifest.HasHost(owner) {
		return name
	}

	return l.To + "/" + name
}

func hostOK(host string) bool {
	_, _, err := manifest.ParseName(host + "/a/a")

	return err == nil && !strings.Contains(host, "/")
}
