package translog

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/rattlery/core/manifest"
)

func leafHash(entry []byte) [32]byte {
	return sha256.Sum256(append([]byte{0}, entry...))
}

func nodeHash(left, right [32]byte) [32]byte {
	buf := make([]byte, 0, 1+len(left)+len(right))
	buf = append(buf, 1)
	buf = append(buf, left[:]...)
	buf = append(buf, right[:]...)

	return sha256.Sum256(buf)
}

func emptyRoot() [32]byte {
	return sha256.Sum256(nil)
}

func isLowerHex(text string, length int) bool {
	if len(text) != length {
		return false
	}

	_, err := hex.DecodeString(text)

	return err == nil && text == lowerHex(text)
}

func lowerHex(text string) string {
	out := []byte(text)
	for index, char := range out {
		if char >= 'A' && char <= 'F' {
			out[index] = char + 'a' - 'A'
		}
	}

	return string(out)
}

func validHash(text string) bool {
	_, err := manifest.ParseHash(text)

	return err == nil
}
