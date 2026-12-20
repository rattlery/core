//go:build !windows

package archive

import (
	"fmt"
	"os"
)

func syncDirs(root *os.Root, dirs []string) error {
	for _, name := range append([]string{"."}, dirs...) {
		dir, err := root.Open(name)
		if err != nil {
			return fmt.Errorf("open %s: %w", name, err)
		}

		err = first(dir.Sync(), dir.Close())
		if err != nil {
			return err
		}
	}

	return nil
}
