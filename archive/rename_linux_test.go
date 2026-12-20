package archive_test

import (
	"errors"
	"io/fs"
	"syscall"
	"testing"

	"github.com/rattlery/core/archive"
)

func TestRenameErrnoFallsBack(t *testing.T) {
	t.Parallel()

	for _, errno := range []syscall.Errno{
		syscall.EINVAL, syscall.ENOSYS, syscall.ENOTSUP, syscall.EOPNOTSUPP,
	} {
		if !errors.Is(archive.MapErrno("a", "b", errno), errors.ErrUnsupported) {
			t.Errorf("%v does not fall back", errno)
		}
	}

	if !errors.Is(archive.MapErrno("a", "b", syscall.EEXIST), fs.ErrExist) {
		t.Error("EEXIST is not an existing path")
	}

	if archive.MapErrno("a", "b", 0) != nil {
		t.Error("success is an error")
	}
}
