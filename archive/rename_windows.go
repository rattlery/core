//nolint:wrapcheck // the contract returns an error of the disk as it came
package archive

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func renameNoReplace(oldPath, newPath string) error {
	src, err := syscall.UTF16PtrFromString(longPath(oldPath))
	if err != nil {
		return err
	}

	dst, err := syscall.UTF16PtrFromString(longPath(newPath))
	if err != nil {
		return err
	}

	err = syscall.MoveFile(src, dst)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldPath, New: newPath, Err: err}
	}

	return nil
}

func longPath(name string) string {
	const (
		maxShortPath = 248
		prefix       = `\\?\`
		uncPrefix    = `\\?\UNC\`
		uncStart     = `\\`
	)

	if len(name) < maxShortPath || strings.HasPrefix(name, prefix) || !filepath.IsAbs(name) {
		return name
	}

	if strings.HasPrefix(name, uncStart) {
		return uncPrefix + name[2:]
	}

	return prefix + name
}
