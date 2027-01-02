package main

import (
	"errors"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/rattlery/core/cargolist"
)

const ourMark = "held by us:"

var errOurs = errors.New("held by us")

// withhold marks the archives of the named packages, so that none is added. Yank marks need no archive.
func withhold(packages []cargolist.Package, names string, out io.Writer) {
	ours := map[string]bool{}

	for part := range strings.SplitSeq(names, ",") {
		if name := strings.TrimSpace(part); name != "" {
			ours[strings.ToLower(name)] = true
		}
	}

	unknown := maps.Clone(ours)

	for _, pkg := range packages {
		name := strings.ToLower(pkg.Name)
		if !ours[name] {
			continue
		}

		delete(unknown, name)

		for i := range pkg.Releases {
			pkg.Releases[i].SHA256 = ourMark + pkg.Releases[i].SHA256
		}
	}

	for _, name := range slices.Sorted(maps.Keys(unknown)) {
		sayf(out, "-hold names %s, which is no package", name)
	}
}
