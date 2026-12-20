package manifest //nolint:testpackage // derive takes dependencies in any order, which no public call allows

import (
	"errors"
	"fmt"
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

func cutManifest(cut int) Manifest {
	var man Manifest

	man.Description = "d"
	man.License = "MIT"
	man.Name = "acme/geometry"
	man.Version = "1.0.0"
	man.Toolchain = Hash([]byte("toolchain"))
	man.Files = []File{{Role: roleSource, Hash: Hash([]byte("source")), Size: 1}}

	for idx := range maxDeps {
		lost := cut / maxDeps
		if idx < cut%maxDeps {
			lost++
		}

		man.Deps = append(man.Deps, Dep{
			Name:     fmt.Sprintf("%039d/n%s", idx, strings.Repeat("x", maxName-1-lost)),
			Version:  "1.0.0-" + strings.Repeat("a", maxVersion-len("1.0.0-")),
			Manifest: Hash([]byte{byte(idx)}),
		})
	}

	man.CacheKey = derive(&man)

	return man
}

func checkCap(t *testing.T, size, full int, want Code) {
	t.Helper()

	man := cutManifest(full - size)

	key, code := CacheKey(man)
	if code != want || (code == "" && key != man.CacheKey) {
		t.Errorf("%d bytes: CacheKey gives %q, %q", size, key, code)
	}

	got := Validate(man)
	if got != want {
		t.Errorf("%d bytes: Validate gives %q", size, got)
	}

	out, err := Encode(man)
	if want != "" {
		if out != nil || !errors.Is(err, want) {
			t.Errorf("%d bytes: Encode gives %d bytes, %v", size, len(out), err)
		}

		return
	}

	if err != nil || len(out) != size {
		t.Errorf("%d bytes: Encode gives %d bytes, %v", size, len(out), err)
	}
}

func TestSizeCap(t *testing.T) {
	t.Parallel()

	const probe = 8192

	small := cutManifest(probe)

	raw, code := write(&small)
	if code != "" {
		t.Fatal(code)
	}

	full := len(raw) + probe

	checkCap(t, maxManifest, full, "")
	checkCap(t, maxManifest+1, full, CodeManifestSize)
}
