package recheck_test

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/rattlery/core/archive"
	"github.com/rattlery/core/recheck"
)

//nolint:paralleltest // counts the allocations of the whole process
func TestAFileOfThreeHundredMegabytesIsNotHeldInMemory(t *testing.T) {
	const (
		big  = 300 << 20
		most = 8 << 20
	)

	base := t.TempDir()
	tar := tarOfOneFile(t, base, big)
	size := tar.Size()

	var before, after runtime.MemStats

	runtime.ReadMemStats(&before)

	hashed, err := archive.SourceHashFrom(tar, size)
	if err != nil || hashed.Size != size {
		t.Fatal(hashed, err)
	}

	err = recheck.UnpackFrom(tar, size, hashed.Hash, filepath.Join(base, "pkg"))
	if err != nil {
		t.Fatal(err)
	}

	runtime.ReadMemStats(&after)

	if used := after.TotalAlloc - before.TotalAlloc; used > most {
		t.Errorf("allocated %d bytes for an archive of %d", used, size)
	}
}

func tarOfOneFile(t *testing.T, base string, big int64) *io.SectionReader {
	t.Helper()

	src := t.TempDir()

	err := os.WriteFile(filepath.Join(src, "big"), nil, 0o600)
	if err == nil {
		err = os.Truncate(filepath.Join(src, "big"), big)
	}

	if err != nil {
		t.Fatal(err)
	}

	tar, err := os.CreateTemp(base, "tar")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		closed := tar.Close()
		if closed != nil {
			t.Error(closed)
		}
	})

	err = archive.Write(tar, os.DirFS(src))
	if err != nil {
		t.Fatal(err)
	}

	size, err := tar.Seek(0, io.SeekCurrent)
	if err != nil {
		t.Fatal(err)
	}

	return io.NewSectionReader(tar, 0, size)
}
