//nolint:wrapcheck // the contract returns an error of the disk as it came
package archive

import (
	"os"
	"sync"
	"sync/atomic"
)

const syncers = 16

func syncAll(root *os.Root, files, dirs []string) error {
	err := atOnce(files, func(name string) error {
		file, err := root.OpenFile(name, os.O_WRONLY, 0)
		if err != nil {
			return err
		}

		return first(file.Sync(), file.Close())
	})
	if err != nil {
		return err
	}

	return syncDirs(root, dirs)
}

// atOnce does the work for many names at a time and returns the error of the earliest that failed.
func atOnce(names []string, work func(string) error) error {
	var (
		group  sync.WaitGroup
		next   atomic.Int64
		failed atomic.Bool
	)

	errs := make([]error, len(names))

	for range min(syncers, len(names)) {
		group.Go(func() {
			for !failed.Load() {
				index := int(next.Add(1)) - 1
				if index >= len(names) {
					return
				}

				errs[index] = work(names[index])
				if errs[index] != nil {
					failed.Store(true)
				}
			}
		})
	}

	group.Wait()

	for _, err := range errs {
		if err != nil {
			return err
		}
	}

	return nil
}
