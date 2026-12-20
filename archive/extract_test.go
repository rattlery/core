//nolint:varnamelen,wrapcheck // test fakes: short names and raw errors keep them readable
package archive_test

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/rattlery/core/archive"
	"github.com/rattlery/core/manifest"
)

var siblingName = regexp.MustCompile(`^\.out\.rtly-[0-9a-f]{16}$`)

type hookReader struct {
	r     io.Reader
	first func()
	last  func()
	ran   bool
}

func (h *hookReader) Read(p []byte) (int, error) {
	if !h.ran {
		h.ran = true

		if h.first != nil {
			h.first()
		}
	}

	n, err := h.r.Read(p)
	if errors.Is(err, io.EOF) && h.last != nil {
		h.last()
		h.last = nil
	}

	return n, err
}

func sibling(t *testing.T, dir string) string {
	t.Helper()

	for _, name := range names(t, dir) {
		if strings.HasPrefix(name, ".out.rtly-") {
			if !siblingName.MatchString(name) {
				t.Errorf("sibling name %q", name)
			}

			return filepath.Join(dir, name)
		}
	}

	t.Error("no sibling directory while reading")

	return ""
}

func archiveOf(t *testing.T, tree *tree) []byte {
	t.Helper()

	var out bytes.Buffer

	err := archive.Write(&out, tree)
	if err != nil {
		t.Fatal(err)
	}

	return out.Bytes()
}

func twoFiles(t *testing.T) []byte {
	t.Helper()

	files := newTree()
	files.add("a", fileNode("one", fileBits))
	files.add("b", fileNode("two", execBits))

	return archiveOf(t, files)
}

func TestExtractModesAndOrder(t *testing.T) {
	t.Parallel()

	raw := twoFiles(t)
	dir := t.TempDir()
	into := filepath.Join(dir, "out")

	var perm fs.FileMode

	hook := &hookReader{r: bytes.NewReader(raw), last: nil, ran: false, first: func() {
		info, err := os.Stat(sibling(t, dir))
		if err != nil {
			t.Error(err)

			return
		}

		perm = info.Mode().Perm()
	}}

	_, err := archive.Extract(hook, int64(len(raw)), manifest.Hash(raw), into)
	if err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(into)
	if err != nil || !info.IsDir() || len(names(t, dir)) != 1 {
		t.Fatalf("into: %v %v, folder %v", info, err, names(t, dir))
	}

	if runtime.GOOS != windowsOS && (perm != 0o700 || info.Mode().Perm() != 0o755) {
		t.Errorf("sibling %v, result %v: want 0700 then 0755", perm, info.Mode().Perm())
	}
}

func TestExtractDiskErrorBeforeLaterRule(t *testing.T) {
	t.Parallel()

	var raw bytes.Buffer

	for _, name := range []string{"a", "b", "a"} {
		head := archive.Block(name, "f", 0)
		_, _ = raw.Write(head[:])
	}

	_, _ = raw.Write(make([]byte, 2*block))

	dir := t.TempDir()
	hook := &hookReader{r: bytes.NewReader(raw.Bytes()), last: nil, ran: false, first: func() {
		write(t, filepath.Join(sibling(t, dir), "b"), "in the way")
	}}

	stats, err := archive.Extract(
		hook,
		int64(raw.Len()),
		manifest.Hash(raw.Bytes()),
		filepath.Join(dir, "out"),
	)
	if !errors.Is(err, fs.ErrExist) || isCode(err) || !noStats(stats) || len(names(t, dir)) != 0 {
		t.Errorf(
			"got %v %+v and %v, want the disk error and an empty folder",
			err,
			stats,
			names(t, dir),
		)
	}
}

func TestExtractRenameNeverReplaces(t *testing.T) {
	t.Parallel()

	raw := twoFiles(t)
	dir := t.TempDir()
	into := filepath.Join(dir, "out")
	hook := &hookReader{r: bytes.NewReader(raw), first: nil, ran: false, last: func() {
		mkdir(t, into)
		write(t, filepath.Join(into, "mine"), "kept")
	}}

	stats, err := archive.Extract(hook, int64(len(raw)), manifest.Hash(raw), into)
	if err == nil || isCode(err) || !noStats(stats) {
		t.Fatalf("got %v %+v, want a disk error", err, stats)
	}

	if got := names(t, dir); len(got) != 1 || got[0] != "out" {
		t.Errorf("folder %v, want only out", got)
	}

	if got := names(t, into); len(got) != 1 || got[0] != "mine" {
		t.Errorf("into holds %v, want only mine", got)
	}
}

func TestExtractReaderError(t *testing.T) {
	t.Parallel()

	raw := twoFiles(t)
	dir := t.TempDir()
	in := io.MultiReader(bytes.NewReader(raw[:block+block]), iotest.ErrReader(boom))

	stats, err := archive.Extract(
		in,
		int64(len(raw)),
		manifest.Hash(raw),
		filepath.Join(dir, "out"),
	)
	if !errors.Is(err, boom) || isCode(err) || !noStats(stats) || len(names(t, dir)) != 0 {
		t.Errorf("got %v %+v and %v, want boom and an empty folder", err, stats, names(t, dir))
	}
}

func TestExtractStatedSizeBeforeAnyDirectory(t *testing.T) {
	t.Parallel()

	for _, size := range []int64{0, 1023, 1025, 4096 - 1, maxFile + block} {
		dir := t.TempDir()

		_, err := archive.Extract(
			iotest.ErrReader(boom),
			size,
			"sha256:abc",
			filepath.Join(dir, "out"),
		)
		if !codeIs(err, badSize) || len(names(t, dir)) != 0 {
			t.Errorf("size %d: got %v and %v", size, err, names(t, dir))
		}
	}
}

func TestExtractDiskChecksBeforeSize(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	mkdir(t, filepath.Join(dir, "out"))

	for _, into := range []string{filepath.Join(dir, "out"), filepath.Join(dir, "none", "out")} {
		_, err := archive.Extract(iotest.ErrReader(io.EOF), 1, "x", into)
		if err == nil || isCode(err) {
			t.Errorf("%s: got %v, want a disk error", into, err)
		}
	}
}

func TestExtractPathWithoutName(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	for filepath.Dir(root) != root {
		root = filepath.Dir(root)
	}

	for _, into := range []string{"", ".", "..", "a/..", root} {
		_, err := archive.Extract(iotest.ErrReader(io.EOF), 1024, "x", into)
		if !errors.Is(err, fs.ErrExist) {
			t.Errorf("%q: got %v, want an existing path", into, err)
		}
	}
}
