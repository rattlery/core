package claims_test

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
)

const standardLoad = "load(\"//bazel:rules.bzl\", \"rattle_library\")\n\n"

func standardTree(t *testing.T, change map[string]string) string {
	t.Helper()

	files := map[string]string{}
	for _, name := range claims.StandardLibraries() {
		files["library/"+name+"/BUILD.bazel"] = standardLoad +
			"rattle_library(\n    name = \"" + name + "\",\n    sliced = True,\n)\n"
		files["library/"+name+"/src/lib.rt"] = "#![total]\n"
	}

	files["library/core/BUILD.bazel"] = standardLoad + `rattle_library(
    name = "core",
    large = True,
    unproved = ["mem-unproved"],
    uses_core = False,
)

filegroup(
    name = "specs",
    srcs = glob([
        "proofs/Impls.antt",
    ]),
    visibility = ["//compiler:__subpackages__"],
)
`
	maps.Copy(files, change)

	dir := t.TempDir()

	for name, text := range files {
		file := filepath.Join(dir, filepath.FromSlash(name))

		err := os.MkdirAll(filepath.Dir(file), 0o750)
		if err == nil {
			err = os.WriteFile(file, []byte(text), 0o600)
		}

		if err != nil {
			t.Fatal(err)
		}
	}

	return dir
}

func TestStandard(t *testing.T) {
	t.Parallel()

	dir := standardTree(t, nil)

	got, err := claims.Standard(dir)
	if err != nil {
		t.Fatal(err)
	}

	names := make([]string, 0, len(got.Libraries))

	for _, plan := range got.Libraries {
		names = append(names, plan.Library)
	}

	if !slices.Equal(names, claims.StandardLibraries()) ||
		!slices.Equal(got.Unproved, []string{"core::mem-unproved"}) {
		t.Fatalf("%v %v", names, got.Unproved)
	}

	for _, prop := range got.Properties {
		open := strings.Contains(prop.Scope, "unproved modules of core")
		if open == (prop.Covers == "core" || strings.HasPrefix(prop.Covers, "core::")) {
			t.Errorf("%s: scope %q", prop.Name, prop.Scope)
		}
	}

	_, err = claims.Package(dir)
	if !errors.Is(err, claims.ErrRefused) {
		t.Errorf("an ordinary plan took the standard library: %v", err)
	}
}

func TestPublished(t *testing.T) {
	t.Parallel()

	pkg := t.TempDir()

	err := os.CopyFS(
		filepath.Join(pkg, filepath.FromSlash(claims.ToolchainTree)),
		os.DirFS(standardTree(t, nil)),
	)
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{claims.ToolchainPackage, "github.com/" + claims.ToolchainPackage} {
		got, failed := claims.Published(name, pkg)
		if failed != nil || len(got.Libraries) != len(claims.StandardLibraries()) ||
			!claims.IsToolchain(name) {
			t.Fatalf("%s: %d libraries, %v", name, len(got.Libraries), failed)
		}
	}

	for _, name := range []string{"ann/rattle-toolchain", "rattlery/other", ""} {
		_, err = claims.Published(name, pkg)
		if !errors.Is(err, claims.ErrRefused) {
			t.Errorf("%q took the standard library's rules: %v", name, err)
		}
	}
}

func TestStandardRefuses(t *testing.T) {
	t.Parallel()

	arena := "library/arena/BUILD.bazel"
	cases := map[string]map[string]string{
		"std without core": {
			arena: standardLoad + "rattle_library(name = \"arena\", uses_core = False)\n",
		},
		"other rules": {
			arena: "load(\"@rattle//bazel:rules.bzl\", \"rattle_library\")\n" +
				"rattle_library(name = \"arena\")\n",
		},
		"other call":     {arena: standardLoad + "genrule(name = \"arena\")\n"},
		"no library":     {arena: standardLoad},
		"open filegroup": {arena: standardLoad + "filegroup(name = \"x\""},
		"hidden sources": {"library/arena/src/BUILD": ""},
	}

	for name, change := range cases {
		_, err := claims.Standard(standardTree(t, change))
		if !errors.Is(err, claims.ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
