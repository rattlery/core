//go:build unix

package archive_test

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/rattlery/core/archive"
	"github.com/rattlery/core/manifest"
)

func modeAt(t *testing.T, path string) os.FileMode {
	t.Helper()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	return info.Mode().Perm()
}

//nolint:paralleltest // umask is process-wide
func TestExtractIgnoresUmask(t *testing.T) {
	files := newTree()
	files.add("a/x", fileNode("one", fileBits))
	files.add("b/run", fileNode("two", execBits))
	files.add("e", dirNode())
	raw := archiveOf(t, files)

	dir := t.TempDir()

	old := syscall.Umask(0o277)
	defer syscall.Umask(old)

	into := filepath.Join(dir, "out")

	_, err := archive.Extract(bytes.NewReader(raw), int64(len(raw)), manifest.Hash(raw), into)
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]os.FileMode{
		"": 0o755, "a": 0o755, "a/x": 0o644, "b": 0o755, "b/run": 0o755, "e": 0o755,
	}
	for name, mode := range want {
		if got := modeAt(t, filepath.Join(into, name)); got != mode {
			t.Errorf("%q has mode %o, want %o", name, got, mode)
		}
	}

	bad := filepath.Join(dir, "bad")

	_, err = archive.Extract(bytes.NewReader(raw), int64(len(raw)), manifest.Hash(nil), bad)
	if !codeIs(err, "HASH_MISMATCH") || len(names(t, dir)) != 1 {
		t.Errorf("got %v and %v", err, names(t, dir))
	}
}
