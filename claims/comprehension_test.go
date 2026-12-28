package claims_test

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestPackageClaimsBesideBinariesOfAComprehension(t *testing.T) {
	t.Parallel()

	// Dependencies on other packages need a manifest, which only a packed version has.
	others := regexp.MustCompile(`"@rattle_framework_\w+//:\w+",`)

	core, err := os.ReadFile("testdata/comprehension/axum_core.BUILD")
	if err != nil {
		t.Fatal(err)
	}

	for name, want := range map[string][]string{
		"json":  {":json"},
		"http":  {":http"},
		"email": {":email"},
		"axum":  {":axum", "core:axum_core"},
	} {
		kept := "testdata/comprehension/" + name + ".BUILD"

		build, err := os.ReadFile(kept) //nolint:gosec // testdata
		if err != nil {
			t.Fatal(err)
		}

		tree := map[string]string{
			rootBuild: others.ReplaceAllString(string(build), ""),
			libFile:   source,
		}
		if name == "axum" {
			tree["core/BUILD"] = others.ReplaceAllString(string(core), "")
			tree["core/src/lib.rt"] = source
			tree["tests/out_of_files.rt"] = source
		}

		out := claimed(t, tree)
		if !slices.Equal(out.got, want) || strings.Contains(out.warnings, "comprehension") ||
			strings.Contains(out.warnings, "not a call") {
			t.Errorf("%s: %v %s", name, out.got, out.warnings)
		}
	}
}

func TestPackageRefusesOtherComprehensions(t *testing.T) {
	t.Parallel()

	const (
		plain = `rattle_library(name = "csv", deps = [":common"])` + "\n"
		dep   = `rattle_library(name = "common")` + "\n"
		each  = ` for n in ["common"]]`
	)

	for form, build := range map[string]string{
		"library of a plain name":         plain + dep + `[rattle_library(name = n)` + each,
		"dependency of a claimed library": plain + `[rattle_library(name = n)` + each,
		"made alias":                      plain + dep + `[alias(name = n, actual = ":other")` + each,
		"test of a claimed library": plain + dep +
			`[rattle_test(name = n, crate = ":csv", tags = [n])` + each,
		"output over a source": plain + dep +
			`[rattle_binary(name = "src/" + n + ".rt")` + each,
		"condition":        plain + dep + `[rattle_binary(name = n) for n in ["a"] if n]`,
		"two loops":        plain + dep + `[rattle_binary(name = n) for n in ["a"] for m in ["b"]]`,
		"names not spelt":  plain + dep + `[rattle_binary(name = n) for n in glob(["*"])]`,
		"call in the call": plain + dep + `[rattle_binary(name = rattle_library(name = n))` + each,
		"indexed":          plain + dep + `[rattle_binary(name = n) for n in ["a"]][0]`,
		"too many names": plain + dep + `[rattle_binary(name = n) for n in [` +
			strings.Repeat(`"a",`, 200_000) + `]]`,
		"variable kept": plain + dep + `[rattle_binary(name = n)` + each + "\n" +
			`rattle_binary(name = n)`,
		"long name written once": plain + dep + `[rattle_binary(name = "` +
			strings.Repeat("x", 300_000) + `") for n in [` + strings.Repeat(`"a",`, 20_000) + `]]`,
		"long list behind a variable": plain + dep + `L = ["` + strings.Repeat("x", 300_000) +
			`"]` + "\n" + `[rattle_binary(name = n, outs = L) for n in [` +
			strings.Repeat(`"a",`, 20_000) + `]]`,
	} {
		out := claimed(t, map[string]string{
			rootBuild: rulesLoad + build + "\n",
			libFile:   source,
		})
		if len(out.got) != 0 || !strings.Contains(out.warnings, `"BUILD.bazel" line `) {
			t.Errorf("%s: %v %s", form, out.got, out.warnings)
		}
	}
}
