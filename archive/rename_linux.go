package archive

import (
	"errors"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	flagNoReplace = 1
	renameatAMD64 = 316
	renameatARM64 = 276
)

func renameNoReplace(from, to string) error {
	var call uintptr

	switch runtime.GOARCH {
	case "amd64":
		call = renameatAMD64
	case "arm64":
		call = renameatARM64
	default:
		return errors.ErrUnsupported
	}

	src, err := syscall.BytePtrFromString(from)
	if err != nil {
		return err
	}

	dst, err := syscall.BytePtrFromString(to)
	if err != nil {
		return err
	}

	cwd := -100

	//nolint:gosec // renameat2 with RENAME_NOREPLACE has no wrapper in the standard library
	_, _, errno := syscall.Syscall6(call, uintptr(cwd), uintptr(unsafe.Pointer(src)),
		uintptr(cwd), uintptr(unsafe.Pointer(dst)), flagNoReplace, 0)
	if errno != 0 {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: errno}
	}

	return nil
}
