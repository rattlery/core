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
	"github.com/rattlery/core/claims"
)

var ErrExists = errors.New("recheck: folder exists")

const (
	bazelrcEnd   = ".bazelrc"
	moduleName   = "MODULE.bazel"
	authoredMode = 0o600
)

//nolint:gochecknoglobals // read-only list
var owned = []string{
	"module.bazel", "module.bazel.lock", "workspace", "workspace.bazel", "repo.bazel",
}

// Unpack extracts the archive into dir, which must not exist but whose parent must, after checking
// it against hash. The build files that only the checker writes are left out, a MODULE.bazel that declares
// dependencies is kept as claims.AuthorFile, and a folder is never replaced.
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

	authored := authoredModule(dir, entries)

	for _, entry := range entries {
		if !Drops(entry.Name(), entry.IsDir()) {
			continue
		}

		err = os.RemoveAll(filepath.Join(dir, entry.Name()))
		if err != nil {
			return fmt.Errorf("recheck: drop build files: %w", err)
		}
	}

	if authored == nil {
		return nil
	}

	err = os.WriteFile(filepath.Join(dir, claims.AuthorFile), authored, authoredMode)
	if err != nil {
		return fmt.Errorf("recheck: keep the author's names: %w", err)
	}

	return nil
}

// Drops tells whether Unpack leaves out the entry of the archive's root with this name.
func Drops(name string, isDir bool) bool {
	lower := strings.Map(lowerRune, name)
	checkers := lower == strings.Map(lowerRune, claims.AuthorFile) ||
		slices.Contains(owned, lower) || strings.HasSuffix(lower, bazelrcEnd)

	return checkers && (!isDir || stands(lower))
}

// authoredModule gives the author's MODULE.bazel when it declares anything.
func authoredModule(dir string, entries []os.DirEntry) []byte {
	for _, entry := range entries {
		if entry.Name() != moduleName || !entry.Type().IsRegular() {
			continue
		}

		path := filepath.Join(dir, moduleName)

		text, err := os.ReadFile(path) //nolint:gosec // the unpacked package

		every := claims.Options{StatedNames: true, RepoRules: true, Sources: nil}
		if err == nil && len(claims.ReadModuleFile(string(text), every).Deps) > 0 {
			return text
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
