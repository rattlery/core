//go:build !linux && !windows

package archive

import "errors"

func renameNoReplace(string, string) error {
	return errors.ErrUnsupported
}
