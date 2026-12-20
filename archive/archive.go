// Package archive reads and writes the one ustar form that a package is logged under.
package archive

import (
	"strings"
)

//nolint:errname // the type name is the contract
type Code string

//nolint:errname // the codes are values of the contract type
const (
	CodeBadHeader    Code = "BAD_HEADER"
	CodeBadType      Code = "BAD_TYPE"
	CodeBadPath      Code = "BAD_PATH"
	CodeBadOrder     Code = "BAD_ORDER"
	CodeClash        Code = "CLASH"
	CodeTooMany      Code = "TOO_MANY"
	CodeBadSize      Code = "BAD_SIZE"
	CodeTrailing     Code = "TRAILING"
	CodeHashMismatch Code = "HASH_MISMATCH"
)

type Stats struct{ Entries, Bytes int64 }

const (
	block      = 512
	endBlocks  = 2
	maxEntries = 100000
	maxPath    = 240
	maxDepth   = 32
	maxFile    = 4294967296
	maxName    = 100
	maxPrefix  = 155
	hashPrefix = "sha256:"
	pathChars  = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-+"
	deviceLen  = 4
)

func (c Code) Error() string {
	return string(c)
}

func sizeOK(size int64) bool {
	return size >= endBlocks*block && size%block == 0 && size <= maxFile
}

func padded(size int64) int64 {
	return (size + block - 1) / block * block
}

type split struct{ prefix, name string }

func splitPath(path string) (split, bool) {
	if len(path) <= maxName {
		return split{prefix: "", name: path}, true
	}

	for idx := min(maxPrefix, len(path)-1); idx >= 0; idx-- {
		if path[idx] != '/' {
			continue
		}

		if len(path)-idx-1 > maxName {
			return split{prefix: "", name: ""}, false
		}

		return split{prefix: path[:idx], name: path[idx+1:]}, true
	}

	return split{prefix: "", name: ""}, false
}

func pathOK(path string) bool {
	if path == "" || len(path) > maxPath {
		return false
	}

	parts := strings.Split(path, "/")
	if len(parts) > maxDepth {
		return false
	}

	for _, part := range parts {
		if !partOK(part) {
			return false
		}
	}

	return true
}

func partOK(part string) bool {
	if part == "" || len(part) > maxName || strings.Trim(part, pathChars) != "" ||
		strings.HasSuffix(part, ".") {
		return false
	}

	stem, _, _ := strings.Cut(strings.ToLower(part), ".")
	switch stem {
	case "con", "prn", "aux", "nul":
		return false
	}

	if len(stem) != deviceLen ||
		(!strings.HasPrefix(stem, "com") && !strings.HasPrefix(stem, "lpt")) {
		return true
	}

	return stem[3] < '1' || stem[3] > '9'
}

func under(prev, parent string) bool {
	return len(prev) > len(parent) && prev[len(parent)] == '/' && strings.HasPrefix(prev, parent)
}

type kind uint8

const (
	parentDir kind = iota + 1
	fileKind
	execKind
	dirKind
)

type tracker struct {
	seen map[string]kind
	prev string
}

func newTracker() *tracker {
	return &tracker{seen: map[string]kind{}, prev: ""}
}

func (t *tracker) parents(path string) (int, error) {
	fresh := 0

	for pos := range len(path) {
		if path[pos] != '/' {
			continue
		}

		known := t.seen[strings.ToLower(path[:pos])]
		if known == 0 {
			fresh++

			continue
		}

		if known != parentDir || !under(t.prev, path[:pos]) {
			return 0, CodeClash
		}
	}

	return fresh, nil
}

func (t *tracker) add(path string, leaf kind) error {
	if t.prev != "" && path <= t.prev {
		return CodeBadOrder
	}

	fresh, err := t.parents(path)
	if err != nil {
		return err
	}

	key := strings.ToLower(path)
	if t.seen[key] != 0 {
		return CodeClash
	}

	if len(t.seen)+fresh+1 > maxEntries {
		return CodeTooMany
	}

	for pos := range len(path) {
		if path[pos] == '/' && t.seen[strings.ToLower(path[:pos])] == 0 {
			t.seen[strings.ToLower(path[:pos])] = parentDir
		}
	}

	t.seen[key] = leaf
	t.prev = path

	return nil
}
