package recheck

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/rattlery/core/archive"
)

var ErrExists = errors.New("recheck: folder exists")

const bazelrcEnd = ".bazelrc"

//nolint:gochecknoglobals // read-only list
var owned = []string{
	"module.bazel", "module.bazel.lock", "workspace", "workspace.bazel", "repo.bazel",
}

// Unpack extracts the archive into dir, which must not exist but whose parent must, after checking
// it against hash. The build files that only the checker writes are left out, and a folder is never replaced.
func Unpack(data []byte, hash, dir string) error {
	return UnpackFrom(bytes.NewReader(data), int64(len(data)), hash, dir)
}

// UnpackFrom is Unpack for the archive in the first size bytes of src, which it reads twice.
func UnpackFrom(src io.ReaderAt, size int64, hash, dir string) error {
	dir = filepath.Clean(dir)

	_, err := os.Lstat(dir)
	if err == nil {
		return fmt.Errorf("%w: %s", ErrExists, dir)
	}

	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("recheck: unpack: %w", err)
	}

	_, _, err = archive.Validate(io.NewSectionReader(src, 0, size), size)
	if err != nil {
		return fmt.Errorf("recheck: unpack: %w", err)
	}

	_, err = archive.Extract(io.NewSectionReader(src, 0, size), size, hash, dir)
	if err != nil {
		return fmt.Errorf("recheck: unpack: %w", err)
	}

	return dropBuildFiles(dir)
}

func dropBuildFiles(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("recheck: drop build files: %w", err)
	}

	for _, entry := range entries {
		lower := strings.Map(lowerRune, entry.Name())
		if !slices.Contains(owned, lower) && !strings.HasSuffix(lower, bazelrcEnd) ||
			entry.IsDir() && !stands(lower) {
			continue
		}

		err = os.RemoveAll(filepath.Join(dir, entry.Name()))
		if err != nil {
			return fmt.Errorf("recheck: drop build files: %w", err)
		}
	}

	return nil
}

// stands tells a folder that takes the place of a file the checker writes. Bazel reads no folder.
func stands(name string) bool {
	return name == bazelrcEnd || strings.HasPrefix(name, "module.bazel")
}

func lowerRune(char rune) rune {
	if char >= 'A' && char <= 'Z' {
		return char + 'a' - 'A'
	}

	return char
}
