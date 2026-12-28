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

// spelling is a crate as a test writes it. A plain one names the library in so many words, and a
// broken one is refused however its test is set.
type spelling struct {
	crate         string
	plain, broken bool
}

func spellings() []spelling {
	return []spelling{
		{`":csv"`, true, false},
		{`"csv"`, true, false},
		{`"//:csv"`, true, false},
		{`":c" + "sv"`, true, false},
		{`PLAIN`, true, false},
		{`r":csv"`, true, true},
		{`""":csv"""`, true, true},
		{`"""\143sv"""`, false, true},
		{`"@//:csv"`, false, false},
		{`"@@//:csv"`, false, false},
		{`":al"`, false, false},
		{`(":csv")`, false, false},
		{`(":c") + "sv"`, false, false},
		{`BRACKETS`, false, false},
		{`"\143sv"`, false, false},
		{"\":c\\\nsv\"", false, false},
		{"\":c\\\r\nsv\"", false, false},
	}
}

func TestPackageRefusesNoMoreForANewSpellingOfACrate(t *testing.T) {
	t.Parallel()

	settings := []string{
		``, `, size = "small"`, `, deps = [":h"]`, `, srcs = ["tests/a.rs"]`,
		`, crate_features = ["x"]`, `, edition = "2021"`, `, data = ["d"]`, `, tags = ["local"]`,
		`, cc_deps = [":h"]`, `, crate_env = {"A": "1"}`, `, flaky = "x"`,
	}

	for _, spelling := range spellings() {
		for idx, setting := range settings {
			harmful := idx > 1
			bundle, err := claims.Package(files(t, map[string]string{
				rootBuild: rulesLoad + `PLAIN = ":csv"` + "\n" + `BRACKETS = (":csv")` + "\n" +
					`rattle_library(name = "csv")` + "\n" + `alias(name = "al", actual = ":csv")` +
					"\n" + `rattle_test(name = "t", crate = ` + spelling.crate + setting + ")\n",
				libFile: source,
			}))

			refused := spelling.plain && (harmful || spelling.broken)
			if (err != nil) != refused {
				t.Errorf("%q %s: %v", spelling.crate, setting, err)
			}

			if err != nil || spelling.broken {
				continue
			}

			warned := strings.Join(bundle.Warnings, "\n")
			listed := slices.Equal(bundle.Libraries[0].Tests, []string{"t"})
			named := strings.Contains(
				warned,
				`the rattle_test "t" is not listed as a test: it sets `,
			)

			if listed == harmful || named != harmful {
				t.Errorf("%q %s: %v %q", spelling.crate, setting, listed, warned)
			}
		}
	}
}

func TestPackageSaysNothingOfABinaryOfAnotherFolder(t *testing.T) {
	t.Parallel()

	for _, crate := range []string{`"//cli:bin"`, `"//cli:al"`, `"//:far"`, `"//odd:bin"`} {
		bundle, err := claims.Package(files(t, map[string]string{
			rootBuild: rulesLoad + `rattle_library(name = "csv")` + "\n" +
				`alias(name = "far", actual = "//cli:al")` + "\n",
			"t/BUILD.bazel": rulesLoad + `rattle_test(name = "t", crate = ` + crate + ")\n",
			"cli/BUILD.bazel": rulesLoad + `rattle_binary(name = "bin")` + "\n" +
				`alias(name = "al", actual = "@//cli:bin")` + "\n",
			"odd/BUILD.bazel": "def f():\n",
			libFile:           source,
		}))
		if err != nil {
			t.Fatalf("%s: %v", crate, err)
		}

		if all := strings.Join(bundle.Warnings, "\n"); strings.Contains(all, "rattle_test") {
			t.Errorf("%s: %s", crate, all)
		}
	}
}

func TestPackageCapsTheWarningsOfTests(t *testing.T) {
	t.Parallel()

	build := rulesLoad + `rattle_library(name = "csv")` + "\n" +
		strings.Repeat(`rattle_test(name = "t", crate = ":gone")`+"\n", 25)

	bundle, err := claims.Package(files(t, map[string]string{rootBuild: build, libFile: source}))
	if err != nil {
		t.Fatal(err)
	}

	got := bundle.Warnings
	if len(got) != 21 || !strings.HasPrefix(got[20], "5 more warnings of tests") {
		t.Errorf("%d %q", len(got), got)
	}
}

func TestPackageReadsAsUnreadableWhatWouldChangeAClaim(t *testing.T) {
	t.Parallel()

	for _, name := range []string{
		`a\nb`, `a\rb`, `a\tb`, `a\012b`, `a\001b`, `a\377b`,
	} {
		_, err := claims.Package(files(t, map[string]string{
			rootBuild: rulesLoad + `rattle_library(name = "csv", unproved = ["` + name + `"])` + "\n",
			libFile:   source,
		}))
		if err == nil {
			t.Errorf("%s: claimed", name)
		}
	}
}

func TestLabelReposReadsARawStringAsWritten(t *testing.T) {
	t.Parallel()

	got := claims.LabelRepos(`["@\163lug//:x", r"@r\163w//:x", r"@raw//:x"]`)
	if !slices.Equal(got, []string{"raw", "slug"}) {
		t.Errorf("%q", got)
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
