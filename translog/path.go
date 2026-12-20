package translog

import (
	"strconv"
	"strings"

	"github.com/rattlery/core/canon"
)

const (
	maxSafe     = 1<<53 - 1
	fullWidth   = 256
	tileBits    = 8
	maxLevel    = 6
	maxPrefix   = 104
	pairParts   = 2
	tripleParts = 3
)

func decimal(text string) (int64, bool) {
	id, ok := decimalID(text)

	//nolint:gosec // canon bounds every number to 2^53
	return int64(id), ok && id <= maxSafe
}

func decimalZero(text string) (int64, bool) {
	if text == "0" {
		return 0, true
	}

	return decimal(text)
}

func tilePath(prefix string, index, width int64) string {
	out := prefix + strconv.FormatInt(index, 10)
	if width != fullWidth {
		out += ".p/" + strconv.FormatInt(width, 10)
	}

	return out
}

func validWidth(text string) (int64, bool) {
	width, ok := decimal(text)

	return width, ok && width >= 1 && width <= fullWidth
}

func versionPath(parts []string, plain, format string) string {
	switch len(parts) {
	case 0:
		return plain
	case 1:
		if number, ok := decimalZero(parts[0]); ok {
			return strings.Replace(format, "%", strconv.FormatInt(number, 10), 1)
		}

		return ""
	default:
		return ""
	}
}

//nolint:cyclop // one flat check for each field of the format
func Path(kind PathKind, parts ...string) string {
	switch kind {
	case PathRoot:
		return versionPath(parts, "trust/root.json", "trust/%.root.json")
	case PathStatus:
		return versionPath(parts, "trust/status.json", "trust/status/%.json")
	case PathTargets, PathSnapshot, PathTimestamp:
		return fixedPath(parts, "trust/"+string(kind)+".json")
	case PathTrust:
		return fixedPath(parts, "trust.json")
	case PathSigstore:
		return fixedPath(parts, "sigstore-root.json")
	case PathNotices:
		return fixedPath(parts, "notices.json")
	case PathCheckpoint:
		return fixedPath(parts, "log/checkpoint")
	case PathSeal:
		return fixedPath(parts, "log/seal")
	case PathTile:
		return tileFile(parts)
	case PathEntries:
		return entriesFile(parts)
	case PathHeads, PathEvidence, PathReceipt, PathBlob:
		return hashFile(string(kind), parts)
	case PathKey:
		return keyFile(parts)
	case PathTombstone:
		return hashFile("blob/tombstone", parts)
	case PathCache:
		return cacheFile(parts)
	case PathChain:
		return chainFile(parts)
	case PathPackage:
		return namedFile(parts, pairParts, "package/", validOwner, validPackageName)
	case PathOwner:
		return namedFile(parts, 1, "owner/", validOwner, nil)
	case PathSearch:
		return searchFile(parts)
	}

	return ""
}

func fixedPath(parts []string, path string) string {
	if len(parts) != 0 {
		return ""
	}

	return path
}

func tileFile(parts []string) string {
	if len(parts) != tripleParts {
		return ""
	}

	level, okLevel := decimalZero(parts[0])
	index, okIndex := decimalZero(parts[1])
	width, okWidth := validWidth(parts[2])

	if !okLevel || !okIndex || !okWidth || level > maxLevel ||
		index > maxSafe>>(tileBits*level+tileBits) {
		return ""
	}

	return tilePath("log/tile/"+strconv.FormatInt(level, 10)+"/", index, width)
}

func entriesFile(parts []string) string {
	if len(parts) != pairParts {
		return ""
	}

	index, okIndex := decimalZero(parts[0])
	width, okWidth := validWidth(parts[1])

	if !okIndex || !okWidth || index > maxSafe>>tileBits {
		return ""
	}

	return tilePath("log/tile/entries/", index, width)
}

func hashFile(prefix string, parts []string) string {
	if len(parts) != 1 || !isLowerHex(parts[0], idLength) {
		return ""
	}

	return prefix + "/sha256/" + parts[0]
}

func keyFile(parts []string) string {
	if len(parts) != 1 || !isLowerHex(parts[0], idLength) {
		return ""
	}

	return "key/" + parts[0]
}

func cacheFile(parts []string) string {
	if len(parts) != pairParts || !validOwner(parts[0]) {
		return ""
	}

	return hashFile("cache/"+parts[0], parts[1:])
}

func chainFile(parts []string) string {
	if len(parts) != pairParts {
		return ""
	}

	page, ok := decimalZero(parts[1])
	if !ok || page > maxSafe>>tileBits || !validChain(parts[0]) {
		return ""
	}

	return "chain/" + parts[0] + "/" + parts[1]
}

func validChain(chain string) bool {
	kind, name, found := strings.Cut(chain, "/")

	return found &&
		(kind == keyOwner && validOwner(name) || kind == keyProduct && validProduct(name))
}

func validPackageName(text string) bool {
	return validName("x/" + text)
}

func namedFile(parts []string, count int, prefix string, first, second func(string) bool) string {
	if len(parts) != count || !first(parts[0]) || (count == pairParts && !second(parts[1])) {
		return ""
	}

	return prefix + strings.Join(parts, "/") + ".json"
}

//nolint:cyclop // one flat check for each field of the format
func searchFile(parts []string) string {
	if len(parts) != 1 {
		return ""
	}

	prefix := parts[0]
	if prefix == "" || len(prefix) > maxPrefix || strings.Count(prefix, "/") > 1 {
		return ""
	}

	for index := range len(prefix) {
		char := prefix[index]
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' && char != '/' {
			return ""
		}
	}

	return "search/" + prefix + ".json"
}

//nolint:cyclop // one flat check for each field of the format
func ParseTombstone(data []byte) (Tombstone, error) {
	var none Tombstone

	value, err := canon.Parse(data, maxEntry)
	if err != nil {
		return none, badEntry()
	}

	fields, ok := members(value)
	if !ok {
		return none, badEntry()
	}

	entry, reason := fields["entry"], fields["reason"]
	index, hasIndex := fields["index"]
	format := fields[keyFormat]
	want := 3

	if hasIndex {
		want++
	}

	if len(fields) != want || entry.Kind != canon.String || !validHash(entry.Text) ||
		reason.Kind != canon.String ||
		format.Kind != canon.Number ||
		format.Number != 1 ||
		!oneOf("withdrawn", "quarantined", "blocked")(reason.Text) ||
		hasIndex != (reason.Text == "blocked") {
		return none, badEntry()
	}

	out := Tombstone{Entry: entry.Text, Reason: reason.Text, Index: 0}

	if hasIndex {
		if index.Kind != canon.Number || index.Number > maxSafe {
			return none, badEntry()
		}

		out.Index = int64(index.Number)
	}

	return out, nil
}
