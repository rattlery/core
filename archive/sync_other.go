//go:build !windows

package archive

import "os"

func syncDirs(root *os.Root, dirs []string) error {
	for _, name := range append([]string{"."}, dirs...) {
		dir, err := root.Open(name)
		if err != nil {
			return err
		}

		err = dir.Sync()

		err = joined(err, dir.Close())
		if err != nil {
			return err
		}
	}

	return nil
}
