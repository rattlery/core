package archive_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/rattlery/core/archive"
)

type moved struct{ source, into string }

const (
	plainTarget  = "plain"
	vacantTarget = "vacant"
	filledTarget = "filled"
)

func renameCase(t *testing.T, target string) moved {
	t.Helper()

	dir := t.TempDir()
	source := filepath.Join(dir, "new")
	into := filepath.Join(dir, "into")

	mkdir(t, source)
	write(t, filepath.Join(source, "x"), "new")

	switch target {
	case plainTarget:
		write(t, into, "old")
	case vacantTarget:
		mkdir(t, into)
	case filledTarget:
		mkdir(t, into)
		write(t, filepath.Join(into, "old"), "old")
	default:
	}

	return moved{source: source, into: into}
}

func TestRenameNeverReplaces(t *testing.T) {
	t.Parallel()

	renames := map[string]func(string, string) error{
		"renameNew":     archive.MoveNew,
		"renameChecked": archive.MoveChecked,
	}

	for name, rename := range renames {
		for _, target := range []string{plainTarget, vacantTarget, filledTarget} {
			paths := renameCase(t, target)
			source, into := paths.source, paths.into

			err := rename(source, into)
			if !errors.Is(err, fs.ErrExist) {
				t.Errorf("%s over %s: got %v", name, target, err)
			}

			_, err = os.Stat(filepath.Join(source, "x"))
			if err != nil {
				t.Errorf("%s over %s: the source is gone: %v", name, target, err)
			}

			if target != vacantTarget && !oldIntact(t, into, target) {
				t.Errorf("%s over %s: the target changed", name, target)
			}
		}
	}
}

func oldIntact(t *testing.T, into, target string) bool {
	t.Helper()

	path := into
	if target == filledTarget {
		path = filepath.Join(into, "old")
	}

	data, err := os.ReadFile(path) //nolint:gosec // a path of the test

	return err == nil && string(data) == "old"
}

func TestRenameFallbackCannotReplaceFileOrFullDirectory(t *testing.T) {
	t.Parallel()

	if runtime.GOOS == windowsOS {
		t.Skip("Windows never uses the fallback")
	}

	for _, target := range []string{plainTarget, filledTarget} {
		paths := renameCase(t, target)
		source, into := paths.source, paths.into

		err := os.Rename(source, into)
		if err == nil || !oldIntact(t, into, target) {
			t.Errorf("os.Rename over %s gave %v", target, err)
		}
	}
}

func TestRenameMovesToAbsentTarget(t *testing.T) {
	t.Parallel()

	for _, rename := range []func(string, string) error{archive.MoveNew, archive.MoveChecked} {
		paths := renameCase(t, "none")
		source, into := paths.source, paths.into

		err := rename(source, into)
		if err != nil {
			t.Fatal(err)
		}

		_, err = os.Stat(filepath.Join(into, "x"))
		if err != nil {
			t.Error(err)
		}
	}
}
