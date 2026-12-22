package recheck

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/rattlery/core/archive"
)

var (
	ErrExists    = errors.New("recheck: folder exists")
	ErrBuildFile = errors.New("recheck: archive ships a build file that only the checker writes")
	ErrArchive   = errors.New("recheck: bad archive header")
)

const (
	block      = 512
	nameEnd    = 100
	sizeAt     = 124
	sizeEnd    = 136
	prefixAt   = 345
	prefixEnd  = 500
	octal      = 8
	sizeBits   = 64
	bazelrcEnd = ".bazelrc"
)

//nolint:gochecknoglobals // read-only list
var owned = []string{"module.bazel", "workspace", "workspace.bazel", "repo.bazel"}

const lockName = "MODULE.bazel.lock"

// Unpack extracts the archive into dir, which must not exist but whose parent must, after checking
// it against hash. It refuses a build file before it writes anything, and never replaces a folder.
func Unpack(data []byte, hash, dir string) error {
	dir = filepath.Clean(dir)

	_, err := os.Lstat(dir)
	if err == nil {
		return fmt.Errorf("%w: %s", ErrExists, dir)
	}

	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("recheck: unpack: %w", err)
	}

	_, _, err = archive.Validate(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return fmt.Errorf("recheck: unpack: %w", err)
	}

	err = refuseBuildFiles(data)
	if err != nil {
		return err
	}

	_, err = archive.Extract(bytes.NewReader(data), int64(len(data)), hash, dir)
	if err != nil {
		return fmt.Errorf("recheck: unpack: %w", err)
	}

	// Bazel would take its module graph from it, and only the checker may say what that is.
	err = os.Remove(filepath.Join(dir, lockName))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("recheck: drop the lockfile: %w", err)
	}

	return nil
}

func cString(field []byte) string {
	text, _, _ := bytes.Cut(field, []byte{0})

	return string(text)
}

func refuseBuildFiles(data []byte) error {
	for pos := 0; pos+block <= len(data); {
		head := data[pos : pos+block]
		if bytes.Equal(head, make([]byte, block)) {
			return nil
		}

		path := cString(head[:nameEnd])
		prefix := cString(head[prefixAt:prefixEnd])

		if prefix != "" {
			path = prefix + "/" + path
		}

		top, _, _ := strings.Cut(path, "/")
		lower := strings.Map(lowerRune, top)

		if slices.Contains(owned, lower) || strings.HasSuffix(lower, bazelrcEnd) {
			return fmt.Errorf("%w: %s", ErrBuildFile, top)
		}

		size, err := strconv.ParseInt(
			strings.TrimSpace(cString(head[sizeAt:sizeEnd])),
			octal,
			sizeBits,
		)
		if err != nil || size < 0 {
			return fmt.Errorf("%w: size", ErrArchive)
		}

		pos += block + int((size+block-1)/block)*block
	}

	return nil
}

func lowerRune(char rune) rune {
	if char >= 'A' && char <= 'Z' {
		return char + 'a' - 'A'
	}

	return char
}
