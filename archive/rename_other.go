//go:build !linux

package archive

import "errors"

func renameNoReplace(string, string) error {
	return errors.ErrUnsupported
}
