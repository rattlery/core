package archive

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	flagNoReplace = 1
	atFDCWD       = -100
	renameatAMD64 = 316
	renameatARM64 = 276
)

func renameErr(oldPath, newPath string, errno syscall.Errno) error {
	switch {
	case errno == 0:
		return nil
	case errno == syscall.EINVAL || errors.Is(errno, errors.ErrUnsupported):
		return errors.ErrUnsupported
	}

	return &os.LinkError{Op: "rename", Old: oldPath, New: newPath, Err: errno}
}

func renameNoReplace(oldPath, newPath string) error {
	var call uintptr

	switch runtime.GOARCH {
	case "amd64":
		call = renameatAMD64
	case "arm64":
		call = renameatARM64
	default:
		return errors.ErrUnsupported
	}

	src, err := syscall.BytePtrFromString(oldPath)
	if err != nil {
		return fmt.Errorf("rename source: %w", err)
	}

	dst, err := syscall.BytePtrFromString(newPath)
	if err != nil {
		return fmt.Errorf("rename target: %w", err)
	}

	cwd := atFDCWD

	//nolint:gosec // renameat2 with RENAME_NOREPLACE has no wrapper in the standard library
	_, _, errno := syscall.Syscall6(call, uintptr(cwd), uintptr(unsafe.Pointer(src)),
		uintptr(cwd), uintptr(unsafe.Pointer(dst)), flagNoReplace, 0)

	return renameErr(oldPath, newPath, errno)
}
