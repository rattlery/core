package archive_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/iotest"

	"github.com/rattlery/core/archive"
	"github.com/rattlery/core/manifest"
)

type zeros struct{ n int64 }

func (z *zeros) Read(p []byte) (int, error) {
	z.n += int64(len(p))

	return len(p), nil
}

type failWriter struct{ err error }

func (f failWriter) Write([]byte) (int, error) { return 0, f.err }

func TestValidateReadsAtMostSizePlusOne(t *testing.T) {
	t.Parallel()

	in := &zeros{n: 0}

	_, _, err := archive.Validate(in, 2*block)
	if !codeIs(err, badSize) || in.n > 2*block+1 {
		t.Errorf("got %v after %d bytes", err, in.n)
	}
}

func TestValidateStatedSizeRange(t *testing.T) {
	t.Parallel()

	for _, size := range []int64{-1, 0, 512, 1023, 1025, 1536 + 1, maxFile + block} {
		in := &zeros{n: 0}

		_, _, err := archive.Validate(in, size)
		if !codeIs(err, badSize) || in.n != 0 {
			t.Errorf("size %d: got %v after %d bytes", size, err, in.n)
		}
	}
}

func TestValidateReaderError(t *testing.T) {
	t.Parallel()

	raw := twoFiles(t)

	hash, stats, err := archive.Validate(
		io.MultiReader(bytes.NewReader(raw[:700]), iotest.ErrReader(boom)),
		int64(len(raw)),
	)
	if !errors.Is(err, boom) || isCode(err) || hash != "" || !noStats(stats) {
		t.Errorf("got %q %+v %v", hash, stats, err)
	}
}

func TestWriteSizeChanges(t *testing.T) {
	t.Parallel()

	for _, extra := range []int64{1, -1} {
		files := newTree()
		n := fileNode("hello", fileBits)
		n.extra = extra
		files.add("f", n)

		err := archive.Write(io.Discard, files)
		if !codeIs(err, badSize) {
			t.Errorf("extra %d: got %v", extra, err)
		}
	}

	empty := newTree()
	grown := fileNode("", fileBits)
	grown.extra = 1
	empty.add("f", grown)

	err := archive.Write(io.Discard, empty)
	if !codeIs(err, badSize) {
		t.Errorf("an empty file that grew: got %v", err)
	}
}

func TestWriteReadErrorAndWriterError(t *testing.T) {
	t.Parallel()

	files := newTree()
	n := fileNode("hello", fileBits)
	n.err = boom
	files.add("f", n)

	err := archive.Write(io.Discard, files)
	if !errors.Is(err, boom) || isCode(err) {
		t.Errorf("read: got %v", err)
	}

	err = archive.Write(failWriter{boom}, twoFilesTree())
	if !errors.Is(err, boom) || isCode(err) {
		t.Errorf("write: got %v", err)
	}
}

func twoFilesTree() *tree {
	files := newTree()
	files.add("a", fileNode("one", fileBits))

	return files
}

func TestWriteOpenedNotRegular(t *testing.T) {
	t.Parallel()

	files := newTree()
	n := fileNode("x", fileBits)
	n.openMode = os.ModeNamedPipe
	files.add("f", n)

	err := archive.Write(io.Discard, files)
	if !codeIs(err, "BAD_TYPE") {
		t.Errorf("got %v", err)
	}
}

func TestWriteOpenedNotRegularComesFirst(t *testing.T) {
	t.Parallel()

	files := newTree()
	files.add("a b", fileNode("x", fileBits))

	odd := fileNode("x", fileBits)
	odd.openMode = fs.ModeDir | execBits
	files.add("z", odd)

	err := archive.Write(io.Discard, files)
	if !codeIs(err, "BAD_TYPE") {
		t.Errorf("got %v", err)
	}
}

func TestValidateWrappedEndIsTheReadersError(t *testing.T) {
	t.Parallel()

	raw := twoFiles(t)
	wrapped := fmt.Errorf("reader: %w", io.EOF)

	_, _, err := archive.Validate(
		io.MultiReader(bytes.NewReader(raw[:700]), iotest.ErrReader(wrapped)),
		int64(len(raw)),
	)
	if !errors.Is(err, wrapped) || codeIs(err, badSize) {
		t.Errorf("got %v", err)
	}
}

func TestWriteCountsEntriesWhileWalking(t *testing.T) {
	t.Parallel()

	const dirs = maxEntries / 2

	files := newTree()
	for i := range dirs {
		files.add(fmt.Sprintf("d%05d/f", i), fileNode("", fileBits))
	}

	err := archive.Write(io.Discard, files)
	if err != nil {
		t.Fatalf("%d files in %d directories: %v", dirs, dirs, err)
	}

	files.add("z", fileNode("", fileBits))
	files.add("zz", fileNode("", fileBits))

	for i := range maxEntries - dirs {
		files.add(fmt.Sprintf("e%05d", i), fileNode("", fileBits))
	}

	err = archive.Write(io.Discard, files)
	if !codeIs(err, "TOO_MANY") {
		t.Errorf("got %v", err)
	}

	link := fileNode("", fileBits)
	link.mode = fs.ModeSymlink | execBits
	files.add("zzz", link)

	err = archive.Write(io.Discard, files)
	if !codeIs(err, "BAD_TYPE") {
		t.Errorf("got %v", err)
	}
}

func TestWriteNeverFollowsLinks(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	write(t, filepath.Join(dir, "target"), "x")

	err := os.Symlink(filepath.Join(dir, "target"), filepath.Join(dir, "link"))
	if err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}

	err = archive.Write(io.Discard, os.DirFS(dir))
	if !codeIs(err, "BAD_TYPE") {
		t.Errorf("got %v", err)
	}
}

func TestWriteFromDisk(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	mkdir(t, filepath.Join(dir, "src"))
	mkdir(t, filepath.Join(dir, "empty"))
	write(t, filepath.Join(dir, "src", "a.txt"), "hello")
	write(t, filepath.Join(dir, "b"), "")

	var out bytes.Buffer

	err := archive.Write(&out, os.DirFS(dir))
	if err != nil {
		t.Fatal(err)
	}

	hash, stats, err := archive.Validate(bytes.NewReader(out.Bytes()), int64(out.Len()))
	if err != nil || stats != (archive.Stats{Entries: 3, Bytes: 5}) ||
		hash != manifest.Hash(out.Bytes()) {
		t.Errorf("got %s %+v %v", hash, stats, err)
	}
}
