package recheck

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/rattlery/core/archive"
)

var ErrBuildFile = errors.New("recheck: archive ships a build file that only the checker writes")

//nolint:gochecknoglobals // read-only list
var owned = []string{"MODULE.bazel", "WORKSPACE", "WORKSPACE.bazel", "REPO.bazel"}

// Unpack extracts the archive into dir, which must not exist, after checking it against hash.
func Unpack(data []byte, hash, dir string) error {
	_, err := archive.Extract(bytes.NewReader(data), int64(len(data)), hash, dir)
	if err != nil {
		return fmt.Errorf("recheck: unpack: %w", err)
	}

	return refuseBuildFiles(dir)
}

func refuseBuildFiles(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("recheck: list package: %w", err)
	}

	for _, entry := range entries {
		name := entry.Name()
		if slices.Contains(owned, name) || strings.HasSuffix(name, ".bazelrc") {
			return fmt.Errorf("%w: %s", ErrBuildFile, name)
		}
	}

	return nil
}
