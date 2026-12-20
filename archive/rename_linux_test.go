package archive

import (
	"errors"
	"io/fs"
	"syscall"
	"testing"
)

func TestRenameErrnoFallsBack(t *testing.T) {
	t.Parallel()

	for _, errno := range []syscall.Errno{
		syscall.EINVAL, syscall.ENOSYS, syscall.ENOTSUP, syscall.EOPNOTSUPP,
	} {
		if !errors.Is(renameErr("a", "b", errno), errors.ErrUnsupported) {
			t.Errorf("%v does not fall back", errno)
		}
	}

	if !errors.Is(renameErr("a", "b", syscall.EEXIST), fs.ErrExist) {
		t.Error("EEXIST is not an existing path")
	}

	if renameErr("a", "b", 0) != nil {
		t.Error("success is an error")
	}
}
