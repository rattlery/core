package recheck

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/rattlery/core/archive"
)

var ErrExists = errors.New("recheck: folder exists")

var ErrBuildFile = errors.New("recheck: archive ships a build file that only the checker writes")

//nolint:gochecknoglobals // read-only list
var owned = []string{"module.bazel", "workspace", "workspace.bazel", "repo.bazel"}

// Unpack extracts the archive into dir, which must not exist but whose parent must, after checking
// it against hash. Nothing is left in the parent when it refuses.
func Unpack(data []byte, hash, dir string) error {
	_, err := os.Lstat(dir)
	if err == nil {
		return fmt.Errorf("%w: %s", ErrExists, dir)
	}

	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("recheck: unpack: %w", err)
	}

	stage, err := os.MkdirTemp(filepath.Dir(dir), ".unpack-")
	if err != nil {
		return fmt.Errorf("recheck: unpack: %w", err)
	}

	err = extractInto(data, hash, stage, dir)

	return errors.Join(err, os.RemoveAll(stage))
}

func extractInto(data []byte, hash, stage, dir string) error {
	pkg := filepath.Join(stage, "pkg")

	_, err := archive.Extract(bytes.NewReader(data), int64(len(data)), hash, pkg)
	if err != nil {
		return fmt.Errorf("recheck: unpack: %w", err)
	}

	err = refuseBuildFiles(pkg)
	if err != nil {
		return err
	}

	err = os.Rename(pkg, dir)
	if err != nil {
		return fmt.Errorf("recheck: unpack: %w", err)
	}

	return nil
}

func refuseBuildFiles(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("recheck: list package: %w", err)
	}

	for _, entry := range entries {
		name := entry.Name()
		lower := strings.ToLower(name)

		if slices.Contains(owned, lower) || strings.HasSuffix(lower, ".bazelrc") {
			return fmt.Errorf("%w: %s", ErrBuildFile, name)
		}
	}

	return nil
}
