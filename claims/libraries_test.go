package claims_test

import (
	"os"
	"slices"
	"strings"
	"testing"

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

func TestLibrariesRefusesWhatItCannotRead(t *testing.T) {
	t.Parallel()

	fine := "rattle_library(name = \"a\")\n"

	for name, build := range map[string]string{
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
