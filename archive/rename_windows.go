//nolint:wrapcheck // the contract returns an error of the disk as it came
package archive

import (
	"os"
	"syscall"
)

func renameNoReplace(oldPath, newPath string) error {
	src, err := syscall.UTF16PtrFromString(oldPath)
	if err != nil {
		return err
	}

	dst, err := syscall.UTF16PtrFromString(newPath)
	if err != nil {
		return err
	}

	err = syscall.MoveFile(src, dst)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldPath, New: newPath, Err: err}
	}

	return nil
}
