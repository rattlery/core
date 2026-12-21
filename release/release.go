// Package release checks the signed checksums.txt of an rtly or toolchain release.
package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/rattlery/core/hybrid"
)

const hexLen = 2 * sha256.Size

var ErrInvalid = errors.New("the release checksums are not valid")

// Sums maps a file name to the lower-case hex SHA-256 that checksums.txt gives it.
type Sums map[string]string

// Verify checks the envelope over checksums.txt against the release keys of the root file (rootfile.Root.Release)
// and returns the file hashes it lists.
func Verify(releaseKeys []hybrid.PublicKey, checksums, envelope []byte) (Sums, error) {
	keys := func(id string) (hybrid.PublicKey, bool) {
		for _, key := range releaseKeys {
			if key.ID() == id {
				return key, true
			}
		}

		return hybrid.PublicKey{}, false
	}

	_, err := hybrid.Open(keys, hybrid.ContextRelease, checksums, bytes.TrimSpace(envelope))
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
		strings.TrimSpace(name) == name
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
