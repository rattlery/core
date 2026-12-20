//nolint:wrapcheck // the contract returns an error of the disk as it came
package archive

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

func renameNew(oldPath, newPath string) error {
	err := renameNoReplace(oldPath, newPath)
	if !errors.Is(err, errors.ErrUnsupported) {
		return err
	}

	return renameChecked(oldPath, newPath)
}

func renameChecked(oldPath, newPath string) error {
	_, err := os.Lstat(newPath)
	if err == nil {
		return fmt.Errorf("archive: %s: %w", newPath, fs.ErrExist)
	}

	return os.Rename(oldPath, newPath)
}
