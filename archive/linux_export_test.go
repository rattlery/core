//go:build linux

package archive

import "syscall"

func MapErrno(oldPath, newPath string, errno syscall.Errno) error {
	return renameErr(oldPath, newPath, errno)
}
