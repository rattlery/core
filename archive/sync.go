//nolint:wrapcheck // the contract returns an error of the disk as it came
package archive

import (
	"os"
)

func syncAll(root *os.Root, files, dirs []string) error {
	for _, name := range files {
		file, err := root.OpenFile(name, os.O_WRONLY, 0)
		if err != nil {
			return err
		}

		err = first(file.Sync(), file.Close())
		if err != nil {
			return err
		}
	}

	return syncDirs(root, dirs)
}
