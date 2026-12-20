//nolint:wrapcheck // the wrapper hands on the errors of the tree it wraps
package archive_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/rattlery/core/archive"
	"github.com/rattlery/core/manifest"
)

const (
	headerOnly = 2048
	bigFile    = 51200
)

func asItCame(err error) bool {
	_, joined := err.(interface{ Unwrap() []error })

	return errors.Is(err, boom) && !joined
}

type countReader struct {
	head []byte
	read int
}

func (c *countReader) Read(dst []byte) (int, error) {
	if len(c.head) == 0 {
		return 0, boom
	}

	count := copy(dst, c.head)
	c.head = c.head[count:]
	c.read += count

	return count, nil
}

func TestStatedSizeAtMaxFile(t *testing.T) {
	t.Parallel()

	_, _, err := archive.Validate(iotest.ErrReader(boom), maxFile)
	if !asItCame(err) {
		t.Errorf("Validate at MAX_FILE gave %v", err)
	}

	_, _, err = archive.Validate(iotest.ErrReader(boom), maxFile+block)
	if !codeIs(err, badSize) {
		t.Errorf("Validate over MAX_FILE gave %v", err)
	}

	into := filepath.Join(t.TempDir(), "out")

	_, err = archive.Extract(iotest.ErrReader(boom), maxFile, manifest.Hash(nil), into)
	if !asItCame(err) {
		t.Errorf("Extract at MAX_FILE gave %v", err)
	}

	_, err = archive.Extract(iotest.ErrReader(boom), maxFile+block, manifest.Hash(nil), into)
	if !codeIs(err, badSize) {
		t.Errorf("Extract over MAX_FILE gave %v", err)
	}
}

func TestReaderErrorIsReturnedAsItCame(t *testing.T) {
	t.Parallel()

	raw := twoFiles(t)
	broken := func() io.Reader {
		return io.MultiReader(bytes.NewReader(raw[:700]), iotest.ErrReader(boom))
	}

	_, _, err := archive.Validate(broken(), int64(len(raw)))
	if !asItCame(err) {
		t.Errorf("Validate gave %v", err)
	}

	into := filepath.Join(t.TempDir(), "out")

	_, err = archive.Extract(broken(), int64(len(raw)), manifest.Hash(raw), into)
	if !asItCame(err) {
		t.Errorf("Extract gave %v", err)
	}
}

type failingClose struct{ fs.File }

type closeFS struct{ fs.FS }

func (c closeFS) Open(name string) (fs.File, error) {
	file, err := c.FS.Open(name)
	if err != nil {
		return nil, err
	}

	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return file, err
	}

	return failingClose{file}, nil
}

func (failingClose) Close() error { return boom }

func TestWriteCloseErrorIsReturnedAsItCame(t *testing.T) {
	t.Parallel()

	err := archive.Write(io.Discard, closeFS{twoFilesTree()})
	if !asItCame(err) {
		t.Errorf("got %v", err)
	}
}

func TestOverrunIsRefusedAtTheHeader(t *testing.T) {
	t.Parallel()

	head := archive.Block("a", "f", bigFile)
	feed := &countReader{head: head[:], read: 0}

	_, _, err := archive.Validate(feed, headerOnly)
	if !codeIs(err, badSize) || feed.read != block {
		t.Errorf("Validate gave %v after %d bytes", err, feed.read)
	}

	feed = &countReader{head: head[:], read: 0}

	_, err = archive.Extract(
		feed,
		headerOnly,
		manifest.Hash(nil),
		filepath.Join(t.TempDir(), "out"),
	)
	if !codeIs(err, badSize) || feed.read != block {
		t.Errorf("Extract gave %v after %d bytes", err, feed.read)
	}
}

func TestWriteDistinctPathCap(t *testing.T) {
	t.Parallel()

	files := newTree()
	for i := range maxEntries - 1 {
		files.add(fmt.Sprintf("d/f%05d", i), fileNode("", fileBits))
	}

	err := archive.Write(io.Discard, files)
	if err != nil {
		t.Errorf("%d paths: %v", maxEntries, err)
	}

	files.add("d/g", fileNode("", fileBits))

	err = archive.Write(io.Discard, files)
	if !codeIs(err, "TOO_MANY") {
		t.Errorf("%d paths: %v", maxEntries+1, err)
	}
}

func TestDirectoryWithASizeIsBadHeader(t *testing.T) {
	t.Parallel()

	head := archive.Block("d", "d", 512)

	var raw bytes.Buffer

	_, _ = raw.Write(head[:])
	_, _ = raw.Write(make([]byte, 512+2*block))

	_, _, err := archive.Validate(&raw, int64(raw.Len()))
	if !codeIs(err, "BAD_HEADER") {
		t.Errorf("got %v", err)
	}
}

func TestChecksumDigitAboveSevenIsBadHeader(t *testing.T) {
	t.Parallel()

	const sumAt, sumDigits = 148, 6

	for _, name := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"} {
		head := archive.Block(name, "f", 0)

		tens, last := head[sumAt+sumDigits-2], head[sumAt+sumDigits-1]
		if tens == '0' {
			continue
		}

		head[sumAt+sumDigits-2], head[sumAt+sumDigits-1] = tens-1, last+8

		raw := append(head[:], make([]byte, 2*block)...)

		_, _, err := archive.Validate(bytes.NewReader(raw), int64(len(raw)))
		if !codeIs(err, "BAD_HEADER") {
			t.Errorf("%s: got %v", name, err)
		}

		return
	}

	t.Fatal("no header with a checksum that can be rewritten")
}

func TestSameLengthParentClash(t *testing.T) {
	t.Parallel()

	files := newTree()
	files.add("A/b", fileNode("", fileBits))
	files.add("B", fileNode("", fileBits))
	files.add("a/x", fileNode("", fileBits))

	err := archive.Write(io.Discard, files)
	if !codeIs(err, "CLASH") {
		t.Errorf("Write gave %v", err)
	}

	var raw bytes.Buffer

	for _, name := range []string{"A/b", "B", "a/x"} {
		head := archive.Block(name, "f", 0)
		_, _ = raw.Write(head[:])
	}

	_, _ = raw.Write(make([]byte, 2*block))

	_, _, err = archive.Validate(&raw, int64(raw.Len()))
	if !codeIs(err, "CLASH") {
		t.Errorf("Validate gave %v", err)
	}
}

func TestWriteTotalSize(t *testing.T) {
	t.Parallel()

	const half = maxFile / 2

	room := int64(maxFile - 2*block - block)

	cases := []struct {
		name  string
		sizes []int64
		ok    bool
	}{
		{"two halves", []int64{half, half}, false},
		{"three quarters twice", []int64{3 * maxFile / 4, 3 * maxFile / 4}, false},
		{"the last byte", []int64{room}, true},
		{"one over", []int64{room + 1}, false},
		{"two files that fit", []int64{1 << 30, room - block - 1<<30}, true},
		{"two files that do not", []int64{1 << 30, room - 1<<30}, false},
		{"far too big", []int64{math.MaxInt64 - 100}, false},
		{"empty files", []int64{0, 0, 0}, true},
	}

	for _, tcase := range cases {
		err := archive.CheckSizes(tcase.sizes...)
		if tcase.ok != (err == nil) || (!tcase.ok && !codeIs(err, badSize)) {
			t.Errorf("%s: got %v", tcase.name, err)
		}
	}
}

func TestWriteTooBigWritesNothing(t *testing.T) {
	t.Parallel()

	files := newTree()
	files.add("a", sizedNode(maxFile/2))
	files.add("b", sizedNode(maxFile/2))

	var out countWriter

	err := archive.Write(&out, files)
	if !codeIs(err, badSize) || out.n != 0 {
		t.Errorf("got %v after %d bytes", err, out.n)
	}
}

func TestNameOfExactlyOneHundredBytes(t *testing.T) {
	t.Parallel()

	const nameMax = 100

	for _, tcase := range []struct {
		size int
		ok   bool
	}{{nameMax, true}, {nameMax + 1, false}} {
		path := strings.Repeat("a", 60) + "/" + strings.Repeat("b", tcase.size)
		head := archive.Block(path, "f", 0)
		raw := append(head[:], make([]byte, 2*block)...)

		_, _, err := archive.Validate(bytes.NewReader(raw), int64(len(raw)))
		if tcase.ok != (err == nil) {
			t.Errorf("name of %d bytes: got %v", tcase.size, err)
		}
	}
}
