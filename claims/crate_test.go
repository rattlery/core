package claims_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
)

// crated plans a library with one rattle_test, whose crate is written as given.
func crated(t *testing.T, crate, more string) claims.Bundle {
	t.Helper()

	bundle, err := claims.Package(files(t, map[string]string{
		rootBuild: rulesLoad + `rattle_library(name = "csv")` + "\n" +
			`alias(name = "other", actual = ":csv")` + "\n" +
			`rattle_test(name = "t", crate = ` + crate + more + ")\n",
		libFile: source,
	}))
	if err != nil {
		t.Fatalf("%s: %v", crate, err)
	}

	return bundle
}

func TestPackageListsATestHoweverItsCrateIsWritten(t *testing.T) {
	t.Parallel()

	for _, crate := range []string{
		`":csv"`, `"csv"`, `"//:csv"`, `"@//:csv"`, `"@@//:csv"`, `(":csv")`, `((":csv"))`,
		`"\143sv"`, `":cs\166"`, "\":c\\\nsv\"", `":other"`, `"@//:other"`,
	} {
		got := crated(t, crate, "")
		if !slices.Equal(got.Libraries[0].Tests, []string{"t"}) || len(got.Warnings) != 0 {
			t.Errorf("%s: %v %q", crate, got.Libraries[0].Tests, got.Warnings)
		}

		_, err := claims.Package(files(t, map[string]string{
			rootBuild: rulesLoad + `rattle_library(name = "csv")` + "\n" +
				`alias(name = "other", actual = ":csv")` + "\n" +
				`rattle_test(name = "t", crate = ` + crate + ", edition = \"2021\")\n",
			libFile: source,
		}))
		if err == nil {
			t.Errorf("%s: a setting of the test was not looked at", crate)
		}
	}
}

func TestPackageWarnsOfATestWithoutALibrary(t *testing.T) {
	t.Parallel()

	const want = `"BUILD.bazel" line 4: the crate of the rattle_test "t" leads to no rattle_library`

	for _, crate := range []string{
		`":gone"`, `"@other//:csv"`, `(":csv",)`, `":\x63sv"`, `r":c\163v"`,
		`select({"//conditions:default": ":csv"})`,
	} {
		got := crated(t, crate, "")

		all := strings.Join(got.Warnings, "\n")
		if len(got.Libraries) != 1 || len(got.Libraries[0].Tests) != 0 ||
			!strings.Contains(all, want) {
			t.Errorf("%s: %+v %s", crate, got.Libraries, all)
		}
	}
}

func TestPackageSaysNothingOfTheTestOfABinary(t *testing.T) {
	t.Parallel()

	const more = "\n" + `rattle_binary(name = "bin")` + "\n" +
		`alias(name = "al", actual = "@//:bin")` + "\n" +
		`alias(name = "far", actual = ":al")` + "\n" +
		`[rattle_binary(name = n) for n in ["one", "two"]]`

	for _, crate := range []string{
		`":bin"`, `"//:bin"`, `"@@//:bin"`, `":al"`, `"far"`, `":two"`,
	} {
		got, err := claims.Package(files(t, map[string]string{
			rootBuild: rulesLoad + `rattle_library(name = "csv")` + more + "\n" +
				`rattle_test(name = "t", crate = ` + crate + ")\n",
			libFile: source,
		}))
		if err != nil {
			t.Fatalf("%s: %v", crate, err)
		}

		if len(got.Libraries[0].Tests) != 0 || len(got.Warnings) != 0 {
			t.Errorf("%s: %v %q", crate, got.Libraries[0].Tests, got.Warnings)
		}
	}
}

func TestPackageWarnsOfATestOfABinaryElsewhere(t *testing.T) {
	t.Parallel()

	bundle, err := claims.Package(files(t, map[string]string{
		rootBuild: rulesLoad + `rattle_library(name = "csv")` + "\n" +
			`rattle_test(name = "t", crate = "//cli:bin")` + "\n" +
			`rattle_test(name = "u", crate = ":bin")` + "\n",
		"cli/BUILD.bazel": rulesLoad + `rattle_binary(name = "bin")` + "\n",
		libFile:           source,
	}))
	if err != nil {
		t.Fatal(err)
	}

	all := strings.Join(bundle.Warnings, "\n")
	for _, name := range []string{`rattle_test "t"`, `rattle_test "u"`} {
		if !strings.Contains(all, name+" leads to no rattle_library") {
			t.Errorf("%s: %s", name, all)
		}
	}
}

func TestPackageReadsTheEscapesOfALoadedModule(t *testing.T) {
	t.Parallel()

	for _, module := range []string{`\100evil//:x.bzl`, "@ev\\\nil//:x.bzl"} {
		out := claimed(t, map[string]string{
			rootBuild: rulesLoad + `load("` + module + `", "mk")` + "\n" +
				`rattle_library(name = "csv")` + "\n",
			libFile: source,
		})
		if len(out.got) != 0 || !strings.Contains(out.warnings, `it loads from "@evil//:x.bzl"`) {
			t.Errorf("%q: %v %s", module, out.got, out.warnings)
		}
	}
}
