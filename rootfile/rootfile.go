// Package rootfile reads the signed root file: the keys that every other signature is checked against.
package rootfile

import (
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
	minLines  = 2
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

// Retired is a former hub key that still verifies what lies below a log index.
type Retired struct {
	Key   hybrid.PublicKey
	Below int64
}

type Root struct {
	Origin    string
	Sources   []Source
	Hub       []hybrid.PublicKey
	Retired   []Retired
	Recheck   []hybrid.PublicKey
	Release   []hybrid.PublicKey
	Root      []hybrid.PublicKey
	Witnesses witness.Policy
	Version   int64
}

type rawKeys struct {
	Keys []string `json:"keys"`
}

type rawRetired struct {
	Key   string `json:"key"`
	Below int64  `json:"below"`
}

type rawHub struct {
	Origin  string       `json:"origin"`
	Keys    []string     `json:"keys"`
	Retired []rawRetired `json:"retired,omitempty"`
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

// Fields a reader does not know are ignored, so the format can grow.
func decode(data []byte, out any) error {
	err := json.Unmarshal(data, out)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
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

	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) < minLines {
		return none, fmt.Errorf("%w: it needs a document line and a signature line", ErrInvalid)
	}

	err := checkSignatures(lines[0], lines[1:], trusted)
	if err != nil {
		return none, err
	}

	return parseDoc([]byte(lines[0]))
}

// One good signature by a trusted key is enough, and lines of other keys are for other readers.
func checkSignatures(doc string, lines []string, trusted []hybrid.PublicKey) error {
	failed := fmt.Errorf("%w: it is not signed by a trusted root key", ErrInvalid)
	signed := false

	for _, line := range lines {
		var sig rawSig

		err := decode([]byte(line), &sig)
		if err != nil {
			return err
		}

		for _, key := range trusted {
			if signed || key.ID() != sig.Key {
				continue
			}

			err = checkSignature(doc, sig, key)
			if err != nil {
				failed = err

				continue
			}

			signed = true
		}
	}

	if signed {
		return nil
	}

	return failed
}

func checkSignature(doc string, sig rawSig, key hybrid.PublicKey) error {
	if sig.Format != Format {
		return fmt.Errorf("%w: signature format %d", ErrInvalid, sig.Format)
	}

	raw, err := base64.StdEncoding.DecodeString(sig.Sig)
	if err != nil {
		return fmt.Errorf("%w: signature text: %w", ErrInvalid, err)
	}

	err = hybrid.Verify(key, hybrid.ContextRoot, []byte(doc), raw)
	if err != nil {
		return fmt.Errorf("%w: signature: %w", ErrInvalid, err)
	}

	return nil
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

	err := decode(line, &doc)
	if err != nil {
		return none, err
	}

	if doc.Format != Format || doc.Version < 1 || doc.Hub.Origin == "" {
		return none, fmt.Errorf("%w: format, version or origin", ErrInvalid)
	}

	out := Root{
		Sources: nil, Hub: nil, Retired: nil, Recheck: nil, Release: nil, Root: nil,
		Witnesses: witness.Policy{}, Origin: doc.Hub.Origin, Version: doc.Version,
	}

	err = parseRoles(&out, &doc)
	if err != nil {
		return none, err
	}

	out.Retired, err = parseRetired(doc.Hub.Retired, out.Hub)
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

func parseRetired(raw []rawRetired, current []hybrid.PublicKey) ([]Retired, error) {
	seen := map[string]bool{}
	for _, key := range current {
		seen[key.ID()] = true
	}

	out := make([]Retired, 0, len(raw))

	for _, one := range raw {
		var key hybrid.PublicKey

		err := key.UnmarshalText([]byte(one.Key))
		if err != nil {
			return nil, fmt.Errorf("%w: retired hub key: %w", ErrInvalid, err)
		}

		if one.Below < 1 || seen[key.ID()] {
			return nil, fmt.Errorf(
				"%w: a retired hub key has no limit or is listed twice",
				ErrInvalid,
			)
		}

		seen[key.ID()] = true

		out = append(out, Retired{Key: key, Below: one.Below})
	}

	return out, nil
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
