// Package manifest reads, checks and writes the manifest a publisher signs.
package manifest

import (
	"crypto/sha256"
	_ "embed" // the licence list is read at build time
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/mod/semver"
)

const (
	MaxManifest     = 65536
	maxDeps         = 256
	maxFiles        = 3
	maxDescription  = 200
	maxKeywords     = 5
	maxKeyword      = 20
	maxFile         = 4294967296
	maxLicenceIDs   = 4
	maxLicence      = 128
	maxOwner        = 39
	maxName         = 64
	maxFullName     = 200
	maxHost         = 100
	maxLabel        = 63
	maxAccountPart  = 64
	loginHost       = "github.com" // its account names follow the GitHub login rule
	maxVersion      = 64
	maxVersionPart  = 2147483647
	hashPrefix      = "sha256:"
	hashDigits      = 64
	lowerHex        = digits + "abcdef"
	firstPrintable  = 0x20
	lastPrintable   = 0x7e
	versionParts    = 3
	decimal         = 10
	deviceNumbers   = "123456789"
	deviceNameBytes = 4
)

//nolint:errname // the type name is the contract
type Code string

//nolint:errname // the codes are values of the contract type
const (
	CodeManifestSize Code = "MANIFEST_SIZE"
	CodeNotCanonical Code = "NOT_CANONICAL"
	CodeNotObject    Code = "NOT_OBJECT"
	CodeFormat       Code = "FORMAT"
	CodeUnknownField Code = "UNKNOWN_FIELD"
	CodeMissingField Code = "MISSING_FIELD"
	CodeCacheKey     Code = "CACHE_KEY"
	CodeDeps         Code = "DEPS"
	CodeDescription  Code = "DESCRIPTION"
	CodeFiles        Code = "FILES"
	CodeKeywords     Code = "KEYWORDS"
	CodeLicense      Code = "LICENSE"
	CodeName         Code = "NAME"
	CodeToolchain    Code = "TOOLCHAIN"
	CodeVersion      Code = "VERSION"
)

const (
	keyName    = "name"
	keyVersion = "version"
	roleSource = "source"
	digits     = "0123456789"
	alphaNum   = digits + "abcdefghijklmnopqrstuvwxyz"
	upper      = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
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
	Keywords                            []string
}

var (
	errHash = errors.New("manifest: bad hash")
	errName = errors.New("manifest: bad name")
)

//go:embed testdata/licences.txt
var licenceList string

//go:embed testdata/free-licences.txt
var freeList string

//nolint:gochecknoglobals // built once from the embedded lists
var (
	licenceIDs = sync.OnceValue(func() map[string]struct{} { return listed(licenceList) })
	freeIDs    = sync.OnceValue(func() map[string]struct{} { return listed(freeList) })
)

func listed(list string) map[string]struct{} {
	_, body, _ := strings.Cut(list, "\n")
	ids := map[string]struct{}{}

	for id := range strings.SplitSeq(strings.TrimSuffix(body, "\n"), "\n") {
		ids[id] = struct{}{}
	}

	return ids
}

func Codes() []Code {
	return []Code{
		CodeManifestSize, CodeNotCanonical, CodeNotObject, CodeFormat, CodeUnknownField,
		CodeMissingField, CodeCacheKey, CodeDeps, CodeDescription, CodeFiles,
		CodeKeywords, CodeLicense, CodeName, CodeToolchain, CodeVersion,
	}
}

func (c Code) Error() string {
	return string(c)
}

func Hash(data []byte) string {
	return FormatHash(sha256.Sum256(data))
}

func FormatHash(sum [32]byte) string {
	return hashPrefix + hex.EncodeToString(sum[:])
}

func LicencesDigest() string {
	return Hash([]byte(licenceList))
}

// Unapproved reports a licence that cannot be met with OSI approved or FSF libre licences alone.
func Unapproved(licence string) bool {
	if !licenceOK(licence) {
		return false
	}

	free := freeIDs()
	isFree := func(id string) bool {
		_, found := free[id]

		return found
	}
	unfree := func(id string) bool { return !isFree(id) }

	if all := strings.Split(licence, " AND "); len(all) > 1 {
		return slices.ContainsFunc(all, unfree)
	}

	return !slices.ContainsFunc(strings.Split(licence, " OR "), isFree)
}

func ParseHash(text string) ([32]byte, error) {
	var out [32]byte

	body, ok := strings.CutPrefix(text, hashPrefix)
	if !ok || len(body) != hashDigits || body != strings.ToLower(body) {
		return out, errHash
	}

	raw, err := hex.DecodeString(body)
	if err != nil {
		return out, errHash
	}

	return [32]byte(raw), nil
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

func keywordOK(text string) bool {
	if len(text) < 1 || len(text) > maxKeyword || text[0] < 'a' || text[0] > 'z' {
		return false
	}

	return strings.Trim(text, alphaNum+"-_") == ""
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

	ids := licenceIDs()

	for _, part := range parts {
		_, found := ids[part]
		if !found {
			return false
		}
	}

	return true
}

//nolint:revive,gocritic // two strings in a row are the contract
func ParseName(text string) (string, string, error) {
	cut := strings.LastIndexByte(text, '/')
	if cut < 0 || len(text) > maxFullName {
		return "", "", errName
	}

	owner, name := text[:cut], text[cut+1:]
	if !ownerOK(owner) || !partOK(name, maxName) || name[0] < 'a' || name[0] > 'z' {
		return "", "", errName
	}

	return owner, name, nil
}

// HasHost reports whether an owner starts with a host.
func HasHost(owner string) bool {
	first, _, _ := strings.Cut(owner, "/")

	return strings.Contains(first, ".")
}

// Account gives the part of an owner behind its host.
func Account(owner string) string {
	if !HasHost(owner) {
		return owner
	}

	_, account, _ := strings.Cut(owner, "/")

	return account
}

// ModuleName is the Bazel module name of a package.
func ModuleName(owner, name string) string {
	if !HasHost(owner) {
		return "rtly_" + owner + "_" + name
	}

	parts := append(strings.Split(owner, "/"), name)
	for i, part := range parts {
		parts[i] = strings.ReplaceAll(part, "_", "__")
	}

	return "rtly_" + strings.Join(parts, "_")
}

func ownerOK(owner string) bool {
	if !HasHost(owner) {
		return partOK(owner, maxOwner)
	}

	host, account, _ := strings.Cut(owner, "/")
	if !hostOK(host) {
		return false
	}

	if host == loginHost {
		return partOK(account, maxOwner)
	}

	for part := range strings.SplitSeq(account, "/") {
		if !accountOK(part) {
			return false
		}
	}

	return true
}

func hostOK(host string) bool {
	if len(host) > maxHost || deviceStem(host) {
		return false
	}

	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) < 1 || len(label) > maxLabel || strings.Trim(label, alphaNum+"-") != "" ||
			strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}

	return len(labels) > 1 && strings.Trim(labels[len(labels)-1], digits) != ""
}

func accountOK(part string) bool {
	if len(part) < 1 || len(part) > maxAccountPart || strings.Trim(part, alphaNum+"._-") != "" {
		return false
	}

	return strings.Trim(part[:1]+part[len(part)-1:], alphaNum) == "" &&
		!strings.Contains(part, "..") && !deviceStem(part)
}

func deviceStem(part string) bool {
	stem, _, _ := strings.Cut(part, ".")

	return Device(stem)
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

	return !Device(part)
}

func Device(part string) bool {
	part = strings.ToLower(part)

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
	if text == "" || strings.Trim(text, digits) != "" ||
		len(text) > 1 && text[0] == '0' {
		return false
	}

	n, err := strconv.ParseUint(text, decimal, 64)

	return err == nil && n <= maxVersionPart
}

func ValidVersion(text string) bool {
	if len(text) > maxVersion {
		return false
	}

	release, build, hasBuild := strings.Cut(text, "+")
	core, pre, hasPre := strings.Cut(release, "-")

	if hasBuild && !buildOK(build) {
		return false
	}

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
		if part == "" || strings.Trim(part, alphaNum+"-") != "" {
			return false
		}

		if strings.Trim(part, digits) == "" && !numberOK(part) {
			return false
		}
	}

	return true
}

func buildOK(build string) bool {
	for part := range strings.SplitSeq(build, ".") {
		if part == "" || strings.Trim(part, alphaNum+upper+"-") != "" {
			return false
		}
	}

	return true
}

func CompareVersions(a, b string) int {
	return semver.Compare("v"+a, "v"+b)
}
