package claims_test

import (
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/rattlery/core/claims"
)

const (
	rulesLoad = `load("@rattle//bazel:rules.bzl", "rattle_library", "rattle_test")` + "\n"
	libBuild  = rulesLoad + `
# the claimed one
rattle_library(
    name = "csv",
    deps = [
        "//common",
        "@rattle//library/std",
    ],
)

rattle_test(name = "csv_test", size = "small", crate = ":csv")
rattle_test(name = "other_test", crate = "//other:other")
`
	commonBuild = rulesLoad + `package(default_visibility = ["//visibility:public"])
rattle_library(name = "common", deps = [])
`
	csv        = "csv"
	libPath    = "coilcsv/BUILD.bazel"
	commonPath = "common/BUILD.bazel"
)

func workspace(t *testing.T, files map[string]string) string {
	t.Helper()

	dir := t.TempDir()
	all := map[string]string{libPath: libBuild, commonPath: commonBuild}
	maps.Copy(all, files)

	for name, text := range all {
		write(t, dir+"/"+name, text)
	}

	return dir
}

func TestLocateNestedLibrary(t *testing.T) {
	t.Parallel()

	dir := workspace(t, map[string]string{"BUILD.bazel": `load("//x:y.bzl", "z")`})

	plan, err := claims.Locate(dir, csv)
	if err != nil {
		t.Fatal(err)
	}

	if plan.Package != "coilcsv" || plan.Library != csv ||
		!slices.Equal(plan.Tests, []string{"csv_test"}) {
		t.Fatalf("plan %+v", plan)
	}
}

func TestLocateRootLibraryKeepsTheClaims(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	write(
		t,
		dir+"/BUILD.bazel",
		rulesLoad+`rattle_library(name = "ascii", deps = ["@rattle//library/std"])
rattle_test(name = "ascii_test", size = "small", crate = ":ascii")`,
	)

	want, err := claims.Bazel(dir)
	if err != nil {
		t.Fatal(err)
	}

	got, err := claims.Locate(dir, "ascii")
	if err != nil {
		t.Fatal(err)
	}

	if got.Package != "" || !slices.Equal(got.Names, want.Names) ||
		!slices.Equal(got.Tests, want.Tests) {
		t.Fatalf("got %+v want %+v", got, want)
	}
}

func hostile() map[string]map[string]string {
	lib := func(extra string) string {
		return rulesLoad + `rattle_library(name = "csv", deps = ["//common"]` + extra + ")"
	}
	dep := func(extra string) string {
		return rulesLoad + `rattle_library(name = "common"` + extra + ")"
	}
	plain := lib("")

	return map[string]map[string]string{
		"own rules file": {
			libPath: `load(":fake.bzl", "rattle_library")` + "\n" + `rattle_library(name = "csv")`,
		},
		"renamed symbol": {
			libPath: `load("@rattle//bazel:rules.bzl", rattle_library = "rattle_test")
rattle_library(name = "csv")`,
		},
		"def":           {libPath: plain + "\ndef rattle_library(**kwargs):\n    pass\n"},
		"assignment":    {libPath: "rattle_library = print\n" + plain},
		"comprehension": {libPath: plain + "\n[x for x in []]"},
		"triple quote": {
			libPath: rulesLoad + `rattle_library(name = "csv", crate_edition = """x""")`,
		},
		"escape":         {libPath: lib(`, crate_edition = "\x32"`)},
		"unproved":       {libPath: lib(", proved = False")},
		"proved string":  {libPath: lib(`, proved = "True"`)},
		"no proof build": {libPath: lib(", proves_on_build = False")},
		"own specs":      {libPath: lib(", specs = []")},
		"own logic":      {libPath: lib(`, logic = ":mine"`)},
		"foreign code":   {libPath: lib(`, cc_deps = [":c"]`)},
		"outside dep": {
			libPath: rulesLoad + `rattle_library(name = "csv", deps = ["@other//:x"])`,
		},
		"main repo dep": {
			libPath: rulesLoad + `rattle_library(name = "csv", deps = ["@//common"])`,
		},
		"two libraries": {"copy/BUILD.bazel": plain},
		"fake dep": {commonPath: `load(":fake.bzl", "rattle_library")
rattle_library(name = "common")`},
		"unproved dep": {commonPath: dep(", proved = False")},
		"dep axioms":   {commonPath: dep(`, axioms = ["Prim.Axiom.lem"]`)},
		"dep unproved": {commonPath: dep(`, unproved = ["io"]`)},
		"alias dep":    {commonPath: `alias(name = "common", actual = "//x:y")`},
		"subpackage":   {"coilcsv/lemmas/BUILD": ""},
		"bazelversion": {".bazelversion": "1.0.0"},
		"wrapper":      {"tools/bazel": "#!/bin/sh"},
		"prelude":      {"tools/build_rules/prelude_bazel": ""},
		"ignore":       {".bazelignore": "coilcsv/lemmas"},
		"project file": {"coilcsv/PROJECT.scl": ""},
	}
}

func TestLocateRefuses(t *testing.T) {
	t.Parallel()

	for name, files := range hostile() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			plan, err := claims.Locate(workspace(t, files), csv)
			if !errors.Is(err, claims.ErrRefused) {
				t.Fatalf("plan %+v, err %v", plan, err)
			}
		})
	}
}

func TestLibraryIsWhatMemorySafetyCovers(t *testing.T) {
	t.Parallel()

	got, err := claims.Library([]claims.Property{
		{
			Name: "memory safe, no undefined behaviour", Status: "proved",
			Says: "", Scope: "", Covers: csv, Statement: "",
		},
	})
	if err != nil || got != csv {
		t.Fatal(got, err)
	}

	_, err = claims.Library(nil)
	if !errors.Is(err, claims.ErrRefused) {
		t.Fatal(err)
	}
}
