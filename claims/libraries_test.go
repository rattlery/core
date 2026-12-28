package claims_test

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rattlery/core/claims"
)

func TestLibrariesReadsTheRealAxumFiles(t *testing.T) {
	t.Parallel()

	for file, want := range map[string]string{
		"axum.BUILD":      "axum out_of_files axum_unproved",
		"axum_core.BUILD": "axum_core",
	} {
		raw, err := os.ReadFile("testdata/comprehension/" + file) //nolint:gosec // the test data
		if err != nil {
			t.Fatal(err)
		}

		names, err := claims.Libraries(writeTree(t, map[string]string{
			rootBuild: string(raw), libFile: "", "tests/out_of_files.rt": "",
		}))
		if err != nil || strings.Join(names, " ") != want {
			t.Errorf("%s: %v %v", file, names, err)
		}
	}
}

// Reading the sources once for each library would take minutes.
func TestLibrariesReadsTheSourcesOfManyLibrariesOnce(t *testing.T) {
	t.Parallel()

	var build strings.Builder
	for i := range 2000 {
		fmt.Fprintf(&build, "rattle_library(name = \"a%d\")\n", i)
	}

	dir := writeTree(t, map[string]string{
		rootBuild: build.String(), libFile: strings.Repeat("fn f() {}\n", 30_000),
	})
	start := time.Now()

	names, err := claims.Libraries(dir)
	if spent := time.Since(start); err != nil || len(names) != 2000 || spent > time.Minute {
		t.Error(len(names), err, spent)
	}
}

func TestLibrariesRefusesWhatItCannotRead(t *testing.T) {
	t.Parallel()

	fine := "rattle_library(name = \"a\")\n"

	for name, build := range map[string]string{
		"long text shared": "L = [\"src/" + strings.Repeat("x", 500_000) + ".rt\"]\n" +
			strings.Repeat("rattle_library(name = \"b\", srcs = L)\n", 100),
		"nothing is proved":    "rattle_library(name = \"a\", proved = False)\n",
		"a setting":            fine + "rattle_library(name = \"b\", proves_on_build = False)\n",
		"proved is not a bool": fine + "rattle_library(name = \"b\", proved = 0)\n",
		"the same name":        fine + "rattle_library(name = \"a\", proved = False)\n",
		"no plain name":        fine + "rattle_library(name = \"-b c\", proved = False)\n",
		"no name":              fine + "rattle_library(proved = False)\n",
		"a hidden library":     "load(\"//:m.bzl\", \"m\")\n" + fine + "m(name = \"b\")\n",
		"no library":           "",
	} {
		names, err := claims.Libraries(writeTree(t, map[string]string{
			rootBuild: build, libFile: "",
		}))
		if err == nil || !slices.Equal(names, nil) {
			t.Errorf("%s: %v %v", name, names, err)
		}
	}
}
