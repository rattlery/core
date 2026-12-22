package claims_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
)

const (
	aBuild  = "a/BUILD.bazel"
	aSource = "a/src/lib.rt"
)

func TestPackageTakesATestThatRepeatsItsLibrary(t *testing.T) {
	t.Parallel()

	target := func(name, args string) string {
		return rulesLoad + "rattle_library(name = \"" + name + "\"" + args + ")\n" +
			"rattle_test(name = \"t\", crate = \":" + name + "\"" + args + ")\n"
	}

	_, err := claims.Package(files(t, map[string]string{
		aBuild:          target("a", `, logic = "@rattle//compiler:front_logic"`),
		aSource:         source,
		"u/BUILD.bazel": target("u", ", proved = False"),
		"u/src/lib.rt":  source,
	}))
	if err != nil {
		t.Fatal(err)
	}
}

func TestPackageTakesAxiomsOfAnUnprovedLibrary(t *testing.T) {
	t.Parallel()

	all := partly()
	all[rootBuild] = rulesLoad +
		`rattle_library(name = "learning", proved = False, axioms = ["ax"], deps = ["//holdout"])`

	bundle, err := claims.Package(files(t, all))
	if err != nil {
		t.Fatal(err)
	}

	for _, prop := range bundle.Properties {
		if prop.Covers == "learning" && prop.Status != stateAssumed {
			t.Errorf("learning: %+v", prop)
		}
	}
}

func TestPackageFollowsUnclaimedDependencies(t *testing.T) {
	t.Parallel()

	library := func(args string) string {
		return rulesLoad + "rattle_library(" + args + ")\n"
	}
	through := func(args string) map[string]string {
		return map[string]string{
			"good/BUILD.bazel": library(`name = "good", deps = ["//n/b:b"]`),
			"good/src/lib.rt":  source,
			"n/MODULE.bazel":   "",
			"n/b/BUILD.bazel":  library(`name = "b", deps = ["//u"]`),
			"u/BUILD.bazel":    library(`name = "u", ` + args),
			"u/src/lib.rt":     source,
		}
	}

	bundle, err := claims.Package(files(t, through(`unproved = ["m"]`)))
	if err != nil {
		t.Fatal(err)
	}

	for _, prop := range bundle.Properties {
		if strings.HasPrefix(prop.Covers, "good") &&
			prop.Scope != "assumes the unproved modules of u" {
			t.Errorf("good: %+v", prop)
		}
	}

	_, err = claims.Package(files(t, through("proved = False")))
	if !errors.Is(err, claims.ErrRefused) ||
		!strings.Contains(err.Error(), "good is proved but depends on u") {
		t.Errorf("an unproved library below: %v", err)
	}
}

func TestPackageTakesAnUnprovedTestOfAPartlyProvedLibrary(t *testing.T) {
	t.Parallel()

	_, err := claims.Package(files(t, map[string]string{
		aBuild: rulesLoad + `rattle_library(name = "good", unproved_tests = ["m"])
rattle_library(name = "other", unproved = ["m"])
rattle_test(name = "t", crate = ":good", proved = False)
rattle_test(name = "o", crate = ":other", proved = False)
`,
		aSource: source,
	}))
	if err != nil {
		t.Fatal(err)
	}
}

func TestPackageTakesAnUnprovedTestOfAProvedLibrary(t *testing.T) {
	t.Parallel()

	all := partly()
	all["tools/BUILD.bazel"] = rulesLoad + `rattle_library(name = "tools")
rattle_test(name = "t", crate = ":tools", proved = False)`

	bundle, err := claims.Package(files(t, all))
	if err != nil || len(bundle.Warnings) > 0 {
		t.Fatal(err, bundle.Warnings)
	}
}

func TestPackageRefusesWhatBazelReadsDifferently(t *testing.T) {
	t.Parallel()

	const (
		library = `rattle_library(name = "a")` + "\n"
		withEnv = `rattle_library(name = "a", crate_env = {"A": "1", "B": "2"})` + "\n" +
			`rattle_test(name = "t", crate = ":a", crate_env = `
	)

	for name, build := range map[string]string{
		"octal escape":    library + `genrule(name = "g", outs = ["\163rc/lib.rt"], cmd = "")`,
		"escaped name":    library + `alias(name = "lib\x2ert", actual = ":a")`,
		"globbed outputs": library + `genrule(name = "g", outs = glob(["x"]), cmd = "")`,
		"True is set":     "True = False\n" + library,
		"None is set":     "None = 1\n" + library,
		"lone return":     "# c\rTrue = 0\n" + library,
		"after a load":    `load("@rules_cc//cc:x.bzl", "cc_library") glob = 1` + "\n" + library,
		"other env":       withEnv + `{"A": "1", "B": "3"})`,
		"less env":        withEnv + `{"A": "1"})`,
	} {
		_, err := claims.Package(files(t, map[string]string{
			aBuild: rulesLoad + build, aSource: source,
		}))
		if !errors.Is(err, claims.ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}

	_, err := claims.Package(files(t, map[string]string{
		aBuild:  rulesLoad + withEnv + `{"B": "2", "A": "1"})` + "\r\n",
		aSource: source,
	}))
	if err != nil {
		t.Errorf("the same env: %v", err)
	}
}

func TestPackageTakesATestThatRepeatsTheAxioms(t *testing.T) {
	t.Parallel()

	all := partly()
	all[rootBuild] = rulesLoad +
		`rattle_library(name = "learning", proved = False, axioms = ["ax"], deps = ["//holdout"])
rattle_test(name = "t", crate = ":learning", proved = False, axioms = ["ax"])`

	bundle, err := claims.Package(files(t, all))
	if err != nil || len(bundle.Warnings) > 0 {
		t.Fatal(err, bundle.Warnings)
	}
}

func TestPackageTakesWhatLeavesTheProofAlone(t *testing.T) {
	t.Parallel()

	dir := files(t, map[string]string{
		rootBuild: `load("@rattle//bazel:rules.bzl", "rattle_library", "rattle_test")
load("@rules_cc//cc:cc_library.bzl", "cc_library")

"""A docstring."""

STACK = 2 << 20
DEPS = ["@rattle//library/std"]

exports_files(["src/shim.js"])

alias(name = "other", actual = ":a")

cc_library(name = "c", srcs = glob(["c/*.c"]))

rattle_library(
    name = "a",
    crate_env = {"VERSION": "1"},
    deps = DEPS + [],
    srcs = glob(["src/**"]),
    tags = ["manual"],
    testonly = True,
    proof_megabytes = STACK,
    cc_deps = [],
)

rattle_test(name = "t", crate = ":a", large = True, tags = ["manual"])
`,
		libFile: source,
	})

	bundle, err := claims.Package(dir)
	if err != nil || len(bundle.Libraries) != 1 || len(bundle.Warnings) > 0 {
		t.Fatal(err, bundle.Warnings)
	}
}

func TestPackageLeavesOnlyTheUnreadableLibraryUnclaimed(t *testing.T) {
	t.Parallel()

	const lib = rulesLoad + `rattle_library(name = "b")`

	for why, text := range map[string]string{
		"calls \"make\"":        lib + "\nmake()\n",
		"makes \"src/lib.rt\"":  lib + "\ngenrule(name = \"g\", outs = [\"src/lib.rt\"])\n",
		"makes \"gen.rt\"":      lib + "\nalias(name = \"gen.rt\", actual = \":b\")\n",
		"loads \"glob\"":        "load(\":f.bzl\", \"glob\")\n" + lib,
		"a string does not end": lib + "\nX = \"",
		"package() sets":        lib + "\npackage(features = [\"x\"])\n",
		"sets cc_deps":          rulesLoad + `rattle_library(name = "b", cc_deps = [":c"])`,
		"sets tags":             rulesLoad + `rattle_library(name = "b", tags = ["no-sandbox"])`,
		"sets srcs":             rulesLoad + `rattle_library(name = "b", srcs = ["//x:y.rt"])`,
	} {
		bundle, err := claims.Package(files(t, map[string]string{
			aBuild:          rulesLoad + `rattle_library(name = "a")`,
			aSource:         source,
			"b/BUILD.bazel": text,
			"b/src/lib.rt":  source,
		}))
		if err != nil || len(bundle.Libraries) != 1 || bundle.Libraries[0].Library != "a" {
			t.Errorf("%s: %+v, %v", why, bundle.Libraries, err)

			continue
		}

		all := strings.Join(bundle.Warnings, "\n")
		if !strings.Contains(all, why) || !strings.Contains(all, `"b/BUILD.bazel" line `) {
			t.Errorf("%s: warnings %s", why, all)
		}
	}
}

func TestPackageClaimsTheShallowestOfOneName(t *testing.T) {
	t.Parallel()

	const lib = rulesLoad + `rattle_library(name = "a")`

	dir := files(t, map[string]string{
		aBuild:                 lib,
		aSource:                source,
		"copies/a/BUILD.bazel": lib,
		"copies/a/src/lib.rt":  source,
		"two/BUILD.bazel": rulesLoad + `rattle_library(name = "second")
rattle_library(name = "first", proved = False)`,
		"two/src/lib.rt": source,
	})

	bundle, err := claims.Package(dir)
	if err != nil {
		t.Fatal(err)
	}

	got := make([]string, 0, len(bundle.Libraries))
	for _, plan := range bundle.Libraries {
		got = append(got, plan.Package+":"+plan.Library)
	}

	if !slices.Equal(got, []string{"a:a", "two:second"}) || len(bundle.Warnings) != 2 {
		t.Errorf("%v %v", got, bundle.Warnings)
	}
}
