package cargolist

import (
	"bytes"

	"github.com/rattlery/core/manifest"
)

type source struct {
	files                          map[string][]byte
	full, short, version, checksum string
	meta                           manifest.Manifest
}

type translation struct {
	files  map[string][]byte
	crates []string
}

// readBuild is the place of the general BUILD reader, for every package that the plain form does not cover.
func readBuild(src *source) (translation, error) {
	if !bytes.Contains(src.files[buildFile], []byte("rattle_library(")) {
		return translation{}, hold(RowLibrary, "BUILD.bazel has no rattle_library")
	}

	return translation{}, hold(RowBuildFile, "BUILD.bazel is not one plain library and its test")
}
