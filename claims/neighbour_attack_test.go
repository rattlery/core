package claims_test

import (
	"slices"
	"testing"

	"github.com/rattlery/core/claims"
)

const (
	evilLoad = `load(":x.bzl", "cc_library")` + "\n"
	evilFile = `def cc_library(name):
    native.alias(name = name, actual = "//deep:other")
`
	plainB = `rattle_library(name = "b")`
)

func TestPackageClaimsNothingWhereANeighboursRuleIsReplaced(t *testing.T) {
	t.Parallel()

	for form, build := range map[string]string{
		"loaded over":            ccLoad + evilLoad + cOnly + plainB,
		"called before the load": evilLoad + cOnly + ccLoad + plainB,
		"set over":               ccLoad + "cc_library = rattle_library\n" + cOnly + plainB,
		"set before the load":    "cc_library = rattle_library\n" + cOnly + ccLoad + plainB,
		"set in a pair":          ccLoad + "x, cc_library = 1, rattle_library\n" + cOnly + plainB,
		"loop variable": ccLoad + `[cc_library(name = "c") for cc_library in [rattle_library]]` +
			"\n" + plainB,
		"passed on":        ccLoad + `[f(name = "c") for f in [cc_library]]` + "\n" + plainB,
		"unpacked name":    ccLoad + `cc_library(**{"name": "src/lib.rt"})` + "\n" + plainB,
		"chosen name":      ccLoad + `cc_library(name = select({"//:x": "c"}))` + "\n" + plainB,
		"kept source name": ccLoad + `N = "src/lib.rt"` + "\n" + "cc_library(name = N)\n" + plainB,
		"joined source name": ccLoad + `cc_library(name = "src/" + "lib.rt")` + "\n" +
			plainB,
		"escaped source name": ccLoad + `cc_library(name = "\163rc/lib.rt")` + "\n" + plainB,
		"alias as a dependency": ccLoad + cOnly + `alias(name = "d", actual = ":c")` + "\n" +
			`rattle_library(name = "b", deps = [":d"])`,
		"chosen dependency": ccLoad + cOnly +
			`rattle_library(name = "b", deps = select({"//:x": [":c"]}))`,
		"dependency of its tests": ccLoad + cOnly +
			`rattle_library(name = "b", test_deps = [":c"])`,
		"root":   ccLoad + cOnly + `rattle_library(name = "b", root = ":c")`,
		"source": ccLoad + cOnly + `rattle_library(name = "b", srcs = [":c"])`,
		"proofs": ccLoad + cOnly + `rattle_library(name = "b", proofs = [":c"])`,
		"specs":  ccLoad + cOnly + `rattle_library(name = "b", specs = [":c"])`,
		"logic":  ccLoad + cOnly + `rattle_library(name = "b", logic = ":c")`,
		"C library in its test": ccLoad + cOnly + plainB + "\n" +
			`rattle_test(name = "t", crate = ":b", cc_deps = [":c"])`,
	} {
		out := claimed(t, map[string]string{
			aBuild:    rulesLoad + `rattle_library(name = "a")`,
			aSource:   source,
			bBuild:    rulesLoad + build,
			bSource:   source,
			"b/x.bzl": evilFile,
		})
		if !slices.Equal(out.got, []string{besideA}) {
			t.Errorf("%s: %v %s", form, out.got, out.warnings)
		}
	}
}

func TestPackageClaimsNothingBelowAReplacedNeighboursRule(t *testing.T) {
	t.Parallel()

	const evil = `cc_library(name = "foo")` + "\n"

	for form, root := range map[string]string{
		"loaded over":            ccLoad + evilLoad + evil,
		"called before the load": evilLoad + evil + ccLoad,
		"set over":               ccLoad + "cc_library = rattle_library\n" + evil,
		"loop variable": ccLoad +
			`[cc_library(name = "foo") for cc_library in [rattle_library]]`,
		"pair": ccLoad + "x, cc_library = 1, rattle_library\n" + evil,
	} {
		out := claimed(t, map[string]string{
			rootBuild: rulesLoad + root,
			macroFile: evilFile,
			deepBuild: rulesLoad + `rattle_library(name = "foo")`,
			deepLib:   source,
		})
		if len(out.got) != 0 {
			t.Errorf("%s: %v %s", form, out.got, out.warnings)
		}
	}
}

func TestPackageTakesNoTestFromANeighboursRule(t *testing.T) {
	t.Parallel()

	bundle, err := claims.Package(files(t, map[string]string{
		"MODULE.bazel": `module(name = "p")
bazel_dep(name = "rules_cc", version = "0.2.18")
local_path_override(module_name = "rules_cc", path = "evil")
`,
		bBuild: rulesLoad + ccLoad + `load("@rules_shell//shell:sh_test.bzl", "sh_test")` + "\n" +
			`sh_test(name = "b.tests", tags = ["b"])` + "\n" + plainB,
		bSource: source,
	}))
	if err != nil {
		t.Log(err)

		return
	}

	for index := range bundle.Libraries {
		plan := &bundle.Libraries[index]
		t.Log(plan.Library, plan.Tests, bundle.Warnings)

		if len(plan.Tests) != 0 {
			t.Errorf("tests %v", plan.Tests)
		}
	}
}
