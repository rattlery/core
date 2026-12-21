// Package rootfile reads the signed root file: the keys that every other signature is checked against.
package rootfile

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/rattlery/core/hybrid"
	"github.com/rattlery/core/witness"
)

const (
	Format    = 1
	maxSource = 8
	sigLines  = 2
)

var (
	ErrInvalid = errors.New("the root file is not valid")
	ErrNoTrust = errors.New("no trusted root key was given")
	ErrOld     = errors.New("the root file is older than one already seen")
)

type Source struct {
	API    string
	Static string
}

type Root struct {
	Origin    string
	Sources   []Source
	Hub       []hybrid.PublicKey
	Recheck   []hybrid.PublicKey
	Release   []hybrid.PublicKey
	Root      []hybrid.PublicKey
	Witnesses witness.Policy
	Version   int64
}

type rawKeys struct {
	Keys []string `json:"keys"`
}

type rawHub struct {
	Origin string   `json:"origin"`
	Keys   []string `json:"keys"`
}

type rawWitnesses struct {
	Keys     []string `json:"keys"`
	Required int      `json:"required"`
}

type rawSource struct {
	API    string `json:"api,omitempty"`
	Static string `json:"static"`
}

type rawDoc struct {
	Hub       rawHub       `json:"hub"`
	Sources   []rawSource  `json:"sources"`
	Recheck   rawKeys      `json:"recheck"`
	Release   rawKeys      `json:"release"`
	Root      rawKeys      `json:"root"`
	Witnesses rawWitnesses `json:"witnesses"`
	Version   int64        `json:"version"`
	Format    int          `json:"format"`
}

type rawSig struct {
	Key    string `json:"key"`
	Sig    string `json:"sig"`
	Format int    `json:"format"`
}

func strict(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	err := dec.Decode(out)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}

	if dec.More() {
		return fmt.Errorf("%w: trailing data", ErrInvalid)
	}

	return nil
}

// Parse reads a root file and checks its signature against the trusted root keys.
// The trusted keys are the ones built into the client, or the root keys of the file it replaces.
func Parse(data []byte, trusted []hybrid.PublicKey) (Root, error) {
	var none Root

	if len(trusted) == 0 {
		return none, ErrNoTrust
	}

	lines := strings.Split(string(data), "\n")
	if len(lines) == sigLines+1 && lines[sigLines] == "" {
		lines = lines[:sigLines]
	}

	if len(lines) != sigLines {
		return none, fmt.Errorf("%w: it needs a document line and a signature line", ErrInvalid)
	}

	err := checkSignature(lines[0], lines[1], trusted)
	if err != nil {
		return none, err
	}

	return parseDoc([]byte(lines[0]))
}

func checkSignature(doc, line string, trusted []hybrid.PublicKey) error {
	var sig rawSig

	err := strict([]byte(line), &sig)
	if err != nil {
		return err
	}

	if sig.Format != Format {
		return fmt.Errorf("%w: signature format %d", ErrInvalid, sig.Format)
	}

	raw, err := base64.StdEncoding.DecodeString(sig.Sig)
	if err != nil {
		return fmt.Errorf("%w: signature text: %w", ErrInvalid, err)
	}

	for _, key := range trusted {
		if key.ID() != sig.Key {
			continue
		}

		err = hybrid.Verify(key, hybrid.ContextRoot, []byte(doc), raw)
		if err != nil {
			return fmt.Errorf("%w: signature: %w", ErrInvalid, err)
		}

		return nil
	}

	return fmt.Errorf("%w: it is not signed by a trusted root key", ErrInvalid)
}

func parseKeys( //nolint:revive // a role is either required or not
	role string, texts []string, needed bool,
) ([]hybrid.PublicKey, error) {
	if needed && len(texts) == 0 {
		return nil, fmt.Errorf("%w: %s has no key", ErrInvalid, role)
	}

	seen := map[string]bool{}
	keys := make([]hybrid.PublicKey, 0, len(texts))

	for _, text := range texts {
		var key hybrid.PublicKey

		err := key.UnmarshalText([]byte(text))
		if err != nil {
			return nil, fmt.Errorf("%w: %s key: %w", ErrInvalid, role, err)
		}

		if seen[key.ID()] {
			return nil, fmt.Errorf("%w: %s lists a key twice", ErrInvalid, role)
		}

		seen[key.ID()] = true

		keys = append(keys, key)
	}

	return keys, nil
}

func parseDoc(line []byte) (Root, error) {
	var (
		none Root
		doc  rawDoc
	)

	err := strict(line, &doc)
	if err != nil {
		return none, err
	}

	if doc.Format != Format || doc.Version < 1 || doc.Hub.Origin == "" {
		return none, fmt.Errorf("%w: format, version or origin", ErrInvalid)
	}

	out := Root{
		Sources: nil, Hub: nil, Recheck: nil, Release: nil, Root: nil,
		Witnesses: witness.Policy{}, Origin: doc.Hub.Origin, Version: doc.Version,
	}

	err = parseRoles(&out, &doc)
	if err != nil {
		return none, err
	}

	out.Witnesses, err = witness.FromRoot(doc.Witnesses.Keys, doc.Witnesses.Required)
	if err != nil {
		return none, fmt.Errorf("%w: witnesses: %w", ErrInvalid, err)
	}

	out.Sources, err = parseSources(doc.Sources)
	if err != nil {
		return none, err
	}

	return out, nil
}

func parseRoles(out *Root, doc *rawDoc) error {
	var err error

	for _, role := range []struct {
		dst    *[]hybrid.PublicKey
		name   string
		texts  []string
		needed bool
	}{
		{&out.Root, "root", doc.Root.Keys, true},
		{&out.Hub, "hub", doc.Hub.Keys, true},
		{&out.Recheck, "recheck", doc.Recheck.Keys, false},
		{&out.Release, "release", doc.Release.Keys, false},
	} {
		*role.dst, err = parseKeys(role.name, role.texts, role.needed)
		if err != nil {
			return err
		}
	}

	return nil
}

func parseSources(raw []rawSource) ([]Source, error) {
	if len(raw) == 0 || len(raw) > maxSource {
		return nil, fmt.Errorf("%w: sources", ErrInvalid)
	}

	out := make([]Source, 0, len(raw))

	for _, src := range raw {
		if !strings.HasPrefix(src.Static, "https://") ||
			src.API != "" && !strings.HasPrefix(src.API, "https://") {
			return nil, fmt.Errorf("%w: a source is not an https address", ErrInvalid)
		}

		out = append(out, Source(src))
	}

	return out, nil
}

// NotOlder refuses a root file whose version is lower than the highest one seen.
func (r *Root) NotOlder(seen int64) error {
	if r.Version < seen {
		return fmt.Errorf("%w: version %d after %d", ErrOld, r.Version, seen)
	}

	return nil
}
