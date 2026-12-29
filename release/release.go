// Package release signs and checks the checksums.txt of a release.
package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/rattlery/core/hybrid"
)

const (
	head   = "rattlery release\n"
	hexLen = 2 * sha256.Size
)

var ErrInvalid = errors.New("the release checksums are not valid")

// Sums maps a file name to the lower-case hex SHA-256 that checksums.txt gives it.
type Sums map[string]string

// Message builds the bytes a release key signs for rtly.
func Message(version string, checksums []byte) ([]byte, error) {
	return Rtly.Message(version, checksums)
}

// Sign returns the envelope that goes beside checksums.txt of this rtly version.
func Sign(signer hybrid.Signer, version string, checksums []byte) ([]byte, error) {
	return Rtly.Sign(signer, version, checksums)
}

// Verify is Product.Verify for rtly.
func Verify(
	releaseKeys []hybrid.PublicKey,
	version string,
	checksums, envelope []byte,
) (Sums, error) {
	return Rtly.Verify(releaseKeys, version, checksums, envelope)
}

// Message builds the bytes a release key signs: they bind checksums.txt to one version of one product.
func (p Product) Message(version string, checksums []byte) ([]byte, error) {
	if p.Repo() == "" || !plain(version) {
		return nil, fmt.Errorf("%w: %q version %q", ErrInvalid, p, version)
	}

	sum := sha256.Sum256(checksums)

	return []byte(head + string(p) + "\n" + version + "\n" + hex.EncodeToString(sum[:]) + "\n"), nil
}

// Sign returns the envelope that goes beside checksums.txt of this version.
func (p Product) Sign(signer hybrid.Signer, version string, checksums []byte) ([]byte, error) {
	_, err := ParseSums(checksums)
	if err != nil {
		return nil, err
	}

	message, err := p.Message(version, checksums)
	if err != nil {
		return nil, err
	}

	envelope, err := hybrid.Seal(signer, hybrid.ContextRelease, message)
	if err != nil {
		return nil, fmt.Errorf("%w: sign: %w", ErrInvalid, err)
	}

	return envelope, nil
}

// Verify checks that the envelope signs this checksums.txt as this version, with a release key of the root file
// (rootfile.Root.Release), and returns the file hashes it lists.
func (p Product) Verify(
	releaseKeys []hybrid.PublicKey,
	version string,
	checksums, envelope []byte,
) (Sums, error) {
	message, err := p.Message(version, checksums)
	if err != nil {
		return nil, err
	}

	keys := func(id string) (hybrid.PublicKey, bool) {
		for _, key := range releaseKeys {
			if key.ID() == id {
				return key, true
			}
		}

		return hybrid.PublicKey{}, false
	}

	_, err = hybrid.Open(keys, hybrid.ContextRelease, message, bytes.TrimSpace(envelope))
	if err != nil {
		return nil, fmt.Errorf("%w: signature: %w", ErrInvalid, err)
	}

	return ParseSums(checksums)
}

// ParseSums reads sha256sum output: a hash, two spaces and a plain file name on every line.
func ParseSums(data []byte) (Sums, error) {
	text := string(data)
	if !strings.HasSuffix(text, "\n") {
		return nil, fmt.Errorf("%w: it does not end with a new line", ErrInvalid)
	}

	out := Sums{}

	for line := range strings.SplitSeq(strings.TrimSuffix(text, "\n"), "\n") {
		sum, name, found := strings.Cut(line, "  ")
		if !found || len(sum) != hexLen || !lowerHex(sum) || !plainName(name) {
			return nil, fmt.Errorf("%w: line %q", ErrInvalid, line)
		}

		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("%w: %s is listed twice", ErrInvalid, name)
		}

		out[name] = sum
	}

	return out, nil
}

func lowerHex(text string) bool {
	_, err := hex.DecodeString(text)

	return err == nil && text == strings.ToLower(text)
}

func plainName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\\*\x00\r") &&
		strings.TrimSpace(name) == name && utf8.ValidString(name)
}

// Check compares the bytes of a file with the hash that checksums.txt lists for its name.
func (s Sums) Check(name string, data []byte) error {
	want, found := s[name]
	if !found {
		return fmt.Errorf("%w: %s is not listed", ErrInvalid, name)
	}

	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != want {
		return fmt.Errorf("%w: %s does not match its checksum", ErrInvalid, name)
	}

	return nil
}
