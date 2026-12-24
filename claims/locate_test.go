package claims_test

import (
	"errors"
	"maps"
	"path"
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
	copyPath   = "copy/BUILD.bazel"
	// No BUILD file loads this macro, so the one library of the name is the copy.
	escapedMacro = "escaped macro"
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

	if got.Package != "" || !slices.Equal(got.Properties, want.Properties) ||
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
		"own specs":      {libPath: lib(`, specs = ["mine.antt"]`)},
		"own logic":      {libPath: lib(`, logic = ":mine"`)},
		"wider logic":    {libPath: lib(`, logic = "@rattle//compiler:logic"`)},
		"listed logic":   {libPath: lib(`, logic = ["@rattle//compiler:front_logic"]`)},
		"foreign code":   {libPath: lib(`, cc_deps = [":c"]`)},
		"outside dep": {
			libPath: rulesLoad + `rattle_library(name = "csv", deps = ["@other//:x"])`,
		},
		"main repo dep": {
			libPath: rulesLoad + `rattle_library(name = "csv", deps = ["@//common"])`,
		},
		"two libraries": {copyPath: plain},
		"test tags": {libPath: plain + "\n" +
			`rattle_test(name = "t", crate = ":csv", tags = ["local", "no-sandbox"])`},
		"test cc deps": {libPath: plain + "\n" +
			`rattle_test(name = "t", crate = ":csv", cc_deps = ["//evil:c"])`},
		"claimed axioms": {libPath: lib(`, axioms = ["Prim.Axiom.lem"]`)},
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

func decoyed() map[string]map[string]string {
	plain := rulesLoad + `rattle_library(name = "csv", deps = ["//common"])`

	return map[string]map[string]string{
		"joined name beside a decoy": {
			libPath:  rulesLoad + `rattle_library(name = "cs" + "v")`,
			copyPath: plain,
		},
		"spaced call beside a decoy": {
			libPath:  rulesLoad + `rattle_library (name = "csv")`,
			copyPath: plain,
		},
		"macro beside a decoy": {
			libPath:  `load("//:d.bzl", "lib")` + "\n" + `lib(name = "csv")`,
			"d.bzl":  `load("@rattle//bazel:rules.bzl", "rattle_library")`,
			copyPath: plain,
		},
		escapedMacro: {
			"d.bzl":  `load("@rattle//bazel:rules.bzl", "rattle_libr\x61ry")`,
			copyPath: plain,
		},
	}
}

func TestLocateRefuses(t *testing.T) {
	t.Parallel()

	cases := hostile()
	maps.Copy(cases, decoyed())

	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			plan, err := claims.Locate(workspace(t, files), csv)
			if name == escapedMacro && plan.Package == path.Dir(copyPath) {
				return
			}

			if !errors.Is(err, claims.ErrRefused) {
				t.Fatalf("plan %+v, err %v", plan, err)
			}
		})
	}
}

func TestLibraryIsWhatMemorySafetyCovers(t *testing.T) {
	t.Parallel()

	root := workspace(t, nil)

	got, err := claims.Library(root, []claims.Property{
		{
			Name: "memory safe, no undefined behaviour", Status: stateProved,
			Says: "", Scope: "", Covers: csv, Statement: "",
		},
	})
	if err != nil || got != csv {
		t.Fatal(got, err)
	}

	_, err = claims.Library(root, nil)
	if !errors.Is(err, claims.ErrRefused) {
		t.Fatal(err)
	}

	got, err = claims.Library("", []claims.Property{{
		Name: "std::memory safe, no undefined behaviour", Status: stateProved,
		Says: "", Scope: "", Covers: "std", Statement: "",
	}})
	if err != nil || got != "std" {
		t.Fatal(got, err)
	}

	write(t, root+"/BUILD.bazel", rulesLoad+`rattle_library(name = "hex")`)

	got, err = claims.Library(root, nil)
	if err != nil || got != "hex" {
		t.Fatal(got, err)
	}
}
