package verify

import (
	"bytes"
	"strings"
)

const (
	sourcePrefix = "source "
	hashDigits   = 64
	maxSumName   = 100
)

func hexLower(text string) bool {
	if text == "" {
		return false
	}

	for _, char := range text {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}

	return true
}

//nolint:cyclop // one ordered judgement
func sumNameOK(name string) bool {
	if name == "" || len(name) > maxSumName {
		return false
	}

	for _, char := range name {
		letter := char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z'
		digit := char >= '0' && char <= '9'

		if !letter && !digit && char != '.' && char != '_' && char != '-' {
			return false
		}
	}

	return true
}

func badSums() error { return fail(CodeBadChecksums, "") }

//nolint:revive,cyclop // the signature is the contract
func ParseChecksums(data []byte, source bool) (Sums, error) {
	out := Sums{Source: "", Files: map[string]string{}}

	if len(data) == 0 || len(data) > MaxChecksums || data[len(data)-1] != '\n' ||
		bytes.ContainsFunc(
			data,
			func(char rune) bool { return char > 0x7e || char < 0x20 && char != '\n' },
		) {
		return out, badSums()
	}

	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")

	if source {
		hash, ok := strings.CutPrefix(lines[0], sourcePrefix)
		if !ok || !validSumHash(hash) {
			return out, badSums()
		}

		out.Source = hash
		lines = lines[1:]
	}

	if len(lines) == 0 {
		return out, badSums()
	}

	last := ""

	for position, line := range lines {
		sum, name, ok := strings.Cut(line, "  ")
		if !ok || len(sum) != hashDigits || !hexLower(sum) || !sumNameOK(name) ||
			position > 0 && name <= last {
			return out, badSums()
		}

		last = name
		out.Files[name] = sum
	}

	return out, nil
}

func validSumHash(hash string) bool {
	digits, ok := strings.CutPrefix(hash, "sha256:")

	return ok && len(digits) == hashDigits && hexLower(digits)
}
