// Package manifest reads, checks and writes the manifest a publisher signs.
package manifest

import (
	"cmp"
	"crypto/sha256"
	_ "embed" // the licence list is read at build time
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

const (
	maxManifest     = 65536
	maxDeps         = 256
	maxFiles        = 3
	maxDescription  = 200
	maxFile         = 4294967296
	maxLicenceIDs   = 4
	maxLicence      = 128
	maxOwner        = 39
	maxName         = 64
	maxVersion      = 64
	maxVersionPart  = 2147483647
	hashPrefix      = "sha256:"
	hashDigits      = 64
	lowerHex        = "0123456789abcdef"
	firstPrintable  = 0x20
	lastPrintable   = 0x7e
	versionParts    = 3
	decimal         = 10
	deviceNumbers   = "123456789"
	deviceNameBytes = 4
)

//nolint:errname // the type name is the contract
type Code string

const (
	codeSize        = "MANIFEST_SIZE"
	codeNotCanon    = "NOT_CANONICAL"
	codeNotObject   = "NOT_OBJECT"
	codeFormat      = "FORMAT"
	codeUnknown     = "UNKNOWN_FIELD"
	codeMissing     = "MISSING_FIELD"
	codeCacheKey    = "CACHE_KEY"
	codeDeps        = "DEPS"
	codeDescription = "DESCRIPTION"
	codeFiles       = "FILES"
	codeLicense     = "LICENSE"
	codeName        = "NAME"
	codeToolchain   = "TOOLCHAIN"
	codeVersion     = "VERSION"
	keyName         = "name"
	keyVersion      = "version"
	roleSource      = "source"
	sizeIndex       = 2
	versionIndex    = 2
	alphaNum        = "0123456789abcdefghijklmnopqrstuvwxyz"
)

type Dep struct{ Name, Version, Manifest string }

type File struct {
	Role, Hash string
	Size       int64
}

type Manifest struct {
	Name, Version, Description, License string
	Toolchain, CacheKey                 string
	Deps                                []Dep
	Files                               []File
}

var (
	errHash = errors.New("manifest: bad hash")
	errName = errors.New("manifest: bad name")
)

//go:embed testdata/licences.txt
var licenceList string

func (c Code) Error() string {
	return string(c)
}

func Hash(data []byte) string {
	sum := sha256.Sum256(data)

	return hashPrefix + hex.EncodeToString(sum[:])
}

func ParseHash(text string) ([32]byte, error) {
	var out [32]byte

	digits, ok := strings.CutPrefix(text, hashPrefix)
	if !ok || len(digits) != hashDigits || strings.Trim(digits, lowerHex) != "" {
		return out, errHash
	}

	_, err := hex.Decode(out[:], []byte(digits))
	if err != nil {
		return out, errHash
	}

	return out, nil
}

func hashOK(text string) bool {
	_, err := ParseHash(text)

	return err == nil
}

func plainText(text string) bool {
	for i := range len(text) {
		char := text[i]
		if char < firstPrintable || char > lastPrintable || char == '"' || char == '\\' {
			return false
		}
	}

	return true
}

func descriptionOK(text string) bool {
	return len(text) >= 1 && len(text) <= maxDescription && plainText(text)
}

func licenceOK(text string) bool {
	if len(text) > maxLicence {
		return false
	}

	parts := strings.Split(text, " OR ")
	if len(parts) == 1 {
		parts = strings.Split(text, " AND ")
	}

	if len(parts) > maxLicenceIDs {
		return false
	}

	for _, part := range parts {
		if part == "" || !strings.Contains(licenceList, "\n"+part+"\n") {
			return false
		}
	}

	return true
}

//nolint:revive,gocritic // two strings in a row are the contract
func ParseName(text string) (string, string, error) {
	owner, name, ok := strings.Cut(text, "/")
	if !ok || !partOK(owner, maxOwner) || !partOK(name, maxName) ||
		name[0] < 'a' || name[0] > 'z' {
		return "", "", errName
	}

	return owner, name, nil
}

func nameOK(text string) bool {
	_, _, err := ParseName(text)

	return err == nil
}

func partOK(part string, limit int) bool {
	if len(part) < 1 || len(part) > limit || strings.Trim(part, alphaNum+"-") != "" {
		return false
	}

	if strings.HasPrefix(part, "-") || strings.HasSuffix(part, "-") ||
		strings.Contains(part, "--") {
		return false
	}

	return !device(part)
}

func device(part string) bool {
	switch part {
	case "con", "prn", "aux", "nul":
		return true
	}

	return len(part) == deviceNameBytes &&
		(strings.HasPrefix(part, "com") || strings.HasPrefix(part, "lpt")) &&
		strings.Contains(deviceNumbers, part[3:])
}

func Skeleton(owner string) string {
	text := strings.ReplaceAll(owner, "-", "")
	text = strings.NewReplacer("0", "o").Replace(text)
	text = strings.NewReplacer("1", "l", "i", "l").Replace(text)
	text = strings.ReplaceAll(text, "rn", "m")

	return strings.ReplaceAll(text, "vv", "w")
}

func numberOK(text string) bool {
	if text == "" || strings.Trim(text, lowerHex[:decimal]) != "" ||
		len(text) > 1 && text[0] == '0' {
		return false
	}

	n, err := strconv.ParseUint(text, decimal, 64)

	return err == nil && n <= maxVersionPart
}

func versionOK(text string) bool {
	if len(text) > maxVersion {
		return false
	}

	core, pre, hasPre := strings.Cut(text, "-")

	nums := strings.Split(core, ".")
	if len(nums) != versionParts {
		return false
	}

	for _, num := range nums {
		if !numberOK(num) {
			return false
		}
	}

	return !hasPre || preOK(pre)
}

func preOK(pre string) bool {
	for part := range strings.SplitSeq(pre, ".") {
		if part == "" || strings.Trim(part, alphaNum) != "" {
			return false
		}

		if strings.Trim(part, lowerHex[:decimal]) == "" && !numberOK(part) {
			return false
		}
	}

	return true
}

func CompareVersions(a, b string) int {
	coreA, preA, hasA := strings.Cut(a, "-")
	coreB, preB, hasB := strings.Cut(b, "-")

	if diff := compareParts(coreA, coreB); diff != 0 {
		return diff
	}

	switch {
	case hasA && !hasB:
		return -1
	case !hasA && hasB:
		return 1
	}

	return compareParts(preA, preB)
}

func compareParts(first, second string) int {
	partsA, partsB := strings.Split(first, "."), strings.Split(second, ".")

	for i := range min(len(partsA), len(partsB)) {
		if diff := comparePart(partsA[i], partsB[i]); diff != 0 {
			return diff
		}
	}

	return cmp.Compare(len(partsA), len(partsB))
}

func comparePart(first, second string) int {
	numA, errA := strconv.ParseUint(first, decimal, 64)
	numB, errB := strconv.ParseUint(second, decimal, 64)

	switch {
	case errA == nil && errB == nil:
		return cmp.Compare(int(min(numA, maxVersionPart+1)), int(min(numB, maxVersionPart+1)))
	case errA == nil:
		return -1
	case errB == nil:
		return 1
	}

	return strings.Compare(first, second)
}
