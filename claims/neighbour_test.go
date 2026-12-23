package claims_test

import (
	"slices"
	"testing"

	"github.com/rattlery/core/claims"
)

const (
	besideA = "a:a"
	ccLoad  = `load("@rules_cc//cc:cc_library.bzl", "cc_library")` + "\n"
	cOnly   = `cc_library(name = "c")` + "\n"
)

func TestPackageClaimsBesideTheOtherModulesRules(t *testing.T) {
	t.Parallel()

	const loads = ccLoad +
		`load("@rules_cc//cc:defs.bzl", "cc_binary", "cc_import", "cc_test")` + "\n" +
		`load("@rules_python//python:py_binary.bzl", "py_binary")` + "\n" +
		`load("@rules_python//python:py_library.bzl", "py_library")` + "\n" +
		`load("@rules_python//python:defs.bzl", "py_test")` + "\n" +
		`load("@rules_shell//shell:sh_binary.bzl", "sh_binary")` + "\n" +
		`load("@rules_shell//shell:sh_library.bzl", "sh_library")` + "\n" +
		`load("@rules_shell//shell:sh_test.bzl", "sh_test")` + "\n"

	const targets = cOnly + `cc_binary(name = "d")
cc_import(name = "e")
cc_test(name = "f")
py_binary(name = "g")
py_library(name = "h")
py_test(name = "i", args = ["$(rootpath :d)"])
sh_binary(name = "j")
sh_library(name = "k")
sh_test(name = "l")
rattle_library(name = "a")
`

	out := claimed(t, map[string]string{aBuild: loads + rulesLoad + targets, aSource: source})
	if !slices.Equal(out.got, []string{besideA}) || out.warnings != "" {
		t.Fatalf("%v %s", out.got, out.warnings)
	}
}

func TestPackageClaimsNothingThroughTheOtherModulesRules(t *testing.T) {
	t.Parallel()

	for form, build := range map[string]string{
		"dependency on a C library": ccLoad + cOnly + `rattle_library(name = "b", deps = [":c"])`,
		"dependency in the module":  `rattle_library(name = "b", deps = ["@rules_cc//cc:c"])`,
		"linked C library":          ccLoad + cOnly + `rattle_library(name = "b", cc_deps = [":c"])`,
		"another name": `load("@rules_cc//cc:cc_library.bzl", rattle_library = "cc_library")` +
			"\n" + `rattle_library(name = "b")`,
		"another rule": `load("@rules_shell//shell:sh_test.bzl", cc_library = "sh_test")` +
			"\n" + `rattle_library(name = "b")`,
		"not a rule": `load("@rules_cc//cc:defs.bzl", "CcInfo")` + "\n" +
			`rattle_library(name = "b")`,
		"another file": `load("@rules_cc//cc:evil.bzl", "cc_library")` + "\n" +
			`rattle_library(name = "b")`,
		"another module": `load("@rules_cc_x//cc:cc_library.bzl", "cc_library")` + "\n" +
			`rattle_library(name = "b")`,
		"no such file": `load("@rules_shell//shell:defs.bzl", "sh_test")` + "\n" +
			`rattle_library(name = "b")`,
		"escaped module": `load("@rules\x5fcc//cc:cc_library.bzl", "cc_library")` + "\n" +
			`rattle_library(name = "b")`,
		"stand-in source": ccLoad + `cc_library(name = "src/lib.rt")` + "\n" +
			`rattle_library(name = "b")`,
	} {
		out := claimed(t, map[string]string{
			aBuild:  rulesLoad + `rattle_library(name = "a")`,
			aSource: source,
			bBuild:  rulesLoad + build,
			bSource: source,
		})
		if !slices.Equal(out.got, []string{besideA}) {
			t.Errorf("%s: %v %s", form, out.got, out.warnings)
		}
	}
}

func TestPackageProvesNothingByTheOtherModulesRules(t *testing.T) {
	t.Parallel()

	bundle, err := claims.Package(files(t, map[string]string{
		aBuild:  rulesLoad + `rattle_library(name = "a")`,
		aSource: source,
		bBuild: rulesLoad + ccLoad + `load("@rules_shell//shell:sh_test.bzl", "sh_test")` + "\n" +
			`cc_library(name = "c")` + "\n" + `sh_test(name = "b_test")` + "\n" +
			`rattle_library(name = "b", proved = False)`,
		bSource: source,
	}))
	if err != nil {
		t.Fatal(err)
	}

	for index := range bundle.Libraries {
		plan := &bundle.Libraries[index]
		for _, prop := range plan.Properties {
			if plan.Library == "b" && prop.Status == "proved" {
				t.Errorf("%s is proved", prop.Name)
			}
		}

		if len(plan.Tests) != 0 {
			t.Errorf("tests %v", plan.Tests)
		}
	}
}
