package claims_test

import (
	"slices"
	"strings"
	"testing"
)

const exportsLoad = `load("@rattle//bazel:rules.bzl", "rattle_exports", "rattle_join")` + "\n"

func TestPackageClaimsBesideACLibraryOfRattle(t *testing.T) {
	t.Parallel()

	out := claimed(t, map[string]string{
		aBuild: exportsLoad + rulesLoad + `rattle_library(name = "a")
rattle_exports(name = "c", crate = ":a", visibility = ["//visibility:public"])
rattle_join(name = "j", crate = ":a", image = ":c", stack_size = 4096)
`,
		aSource: source,
	})
	if !slices.Equal(out.got, []string{besideA}) || out.warnings != "" {
		t.Fatalf("%v %s", out.got, out.warnings)
	}
}

func TestPackageClaimsNothingThroughACLibraryOfRattle(t *testing.T) {
	t.Parallel()

	const lib = `rattle_library(name = "b")` + "\n"

	exports := exportsLoad + `rattle_exports(name = "c", crate = "//a")` + "\n"

	for form, build := range map[string]string{
		"dependency on it": exports + `rattle_library(name = "b", deps = [":c"])`,
		"a macro of the package": `load("//b:x.bzl", "rattle_exports")` + "\n" +
			`rattle_exports(name = "c")` + "\n" + lib,
		"a macro under the same label": `load(":rules.bzl", "rattle_join")` + "\n" +
			`rattle_join(name = "c")` + "\n" + lib,
		"defined here": "def rattle_exports(name):\n    pass\n" + lib,
		"another Rattle file": `load("@rattle//bazel:foreign.bzl", "rattle_exports")` + "\n" +
			`rattle_exports(name = "c")` + "\n" + lib,
		"another rule under its name": `load("@rattle//bazel:rules.bzl", ` +
			`rattle_exports = "rattle_binary")` + "\n" + `rattle_exports(name = "c")` + "\n" + lib,
		"a select as its name": exportsLoad +
			`rattle_exports(name = select({}), crate = "//a")` + "\n" + lib,
		"stand-in source": exportsLoad +
			`rattle_exports(name = "src/lib.rt", crate = "//a")` + "\n" + lib,
		"stand-in of a file": exportsLoad +
			`rattle_join(name = "src", crate = "//a", image = ":i", outs = ["x.rs"])` + "\n" + lib,
	} {
		out := claimed(t, map[string]string{
			aBuild:  rulesLoad + `rattle_library(name = "a")`,
			aSource: source,
			bBuild:  rulesLoad + build,
			bSource: source,
		})
		if !slices.Equal(out.got, []string{besideA}) || strings.TrimSpace(out.warnings) == "" {
			t.Errorf("%s: %v %s", form, out.got, out.warnings)
		}
	}
}
