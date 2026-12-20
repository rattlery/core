package manifest //nolint:testpackage // derive takes dependencies in any order, which no public call allows

import (
	"os"
	"strings"
	"testing"
)

func TestDeriveVectors(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/manifest/cachekey.tsv")
	if err != nil {
		t.Fatal(err)
	}

	for line := range strings.Lines(string(raw)) {
		if strings.HasPrefix(line, "#") {
			continue
		}

		cols := strings.Split(strings.TrimSuffix(line, "\n"), "\t")

		var built Manifest

		built.Toolchain = cols[0]
		built.Files = []File{{Role: roleSource, Hash: cols[1], Size: 1}}

		if cols[2] != "-" {
			for dep := range strings.SplitSeq(cols[2], ",") {
				parts := strings.Fields(dep)
				built.Deps = append(
					built.Deps,
					Dep{Name: parts[0], Version: parts[1], Manifest: parts[2]},
				)
			}
		}

		if got := derive(&built); got != cols[3] {
			t.Errorf("key of %q is %s, want %s", cols[:3], got, cols[3])
		}
	}
}

func TestLicenceListMatchesVectors(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/manifest/licences.txt")
	if err != nil {
		t.Fatal(err)
	}

	if string(raw) != licenceList {
		t.Error("manifest/licences.txt differs from testdata/manifest/licences.txt")
	}
}
