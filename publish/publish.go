// Package publish builds the bytes an owner key signs on a publish.
package publish

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/rattlery/core/manifest"
)

const (
	legacyHead = "rattlery publish\n"
	claimsHead = "rattlery publish 2\n"
	hashLen    = 64
)

var ErrInvalid = errors.New("publish: a field of the message is not valid")

// LegacyMessage builds form 1, which covers the archive only, so old signatures still verify.
func LegacyMessage(name, version, archiveSHA256 string) ([]byte, error) {
	if !validPackage(name, version) || !validHash(archiveSHA256) {
		return nil, ErrInvalid
	}

	return []byte(legacyHead + name + "\n" + version + "\n" + archiveSHA256 + "\n"), nil
}

// ClaimsMessage builds form 2, which covers the archive and the claims uploaded beside it.
func ClaimsMessage(name, version, archiveSHA256, claimsSHA256 string) ([]byte, error) {
	if !validPackage(name, version) || !validHash(archiveSHA256) || !validHash(claimsSHA256) {
		return nil, ErrInvalid
	}

	return []byte(
		claimsHead + name + "\n" + version + "\n" + archiveSHA256 + "\n" + claimsSHA256 + "\n",
	), nil
}

// ClaimsHash is the lower-case hex sha256 of the claims bytes.
func ClaimsHash(claims []byte) string {
	sum := sha256.Sum256(claims)

	return hex.EncodeToString(sum[:])
}

func validPackage(name, version string) bool {
	_, _, err := manifest.ParseName(name)

	return err == nil && manifest.ValidVersion(version)
}

func validHash(text string) bool {
	if len(text) != hashLen {
		return false
	}

	for _, char := range text {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}

	return true
}
