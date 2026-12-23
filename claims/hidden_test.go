package claims_test

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
)

const (
	deepBuild = "deep/BUILD.bazel"
	deepLib   = "deep/src/lib.rt"
	bSource   = "b/src/lib.rt"
	macroFile = "x.bzl"
	lowLib    = "other/low:low"
	lowestLib = "deep/low/er:foo"
)

type outcome struct {
	warnings string
	got      []string
}

func claimed(t *testing.T, tree map[string]string) outcome {
	t.Helper()

	bundle, err := claims.Package(files(t, tree))
	if err != nil {
		return outcome{got: nil, warnings: err.Error()}
	}

	got := make([]string, 0, len(bundle.Libraries))
	for index := range bundle.Libraries {
		plan := &bundle.Libraries[index]
		got = append(got, plan.Package+":"+plan.Library)
	}

	slices.Sort(got)

	return outcome{got: got, warnings: strings.Join(bundle.Warnings, "\n")}
}

func TestPackageClaimsNothingBelowAnUnreadName(t *testing.T) {
	t.Parallel()

	const open = `, proved = False, deps = [d for d in []])`

	for form, root := range map[string]string{
		"constant":      `N = "foo"` + "\n" + `rattle_library(name = N` + open,
		"concatenation": `rattle_library(name = "f" + "oo"` + open,
		"literal":       `rattle_library(name = "foo"` + open,
		"comprehension": `[rattle_library(name = n, proved = False) for n in ["foo"]]`,
		"loop":          "for n in [\"foo\"]:\n    rattle_library(name = n, proved = False)",
		"renamed rule":  `load("@rattle//bazel:rules.bzl", rl = "rattle_library")` + "\n" + `rl(name = "foo")`,
		"kept rule":     `r = rattle_library`,
		"macro":         `load(":x.bzl", "mk")` + "\n" + `mk("foo")`,
		"other's macro": `load("@other//:x.bzl", "mk")` + "\n" + `mk("foo")`,
		"other's name":  `load("@other//:x.bzl", "mk")` + "\n" + `mk(name = "foo")`,
		"alias":         `alias(name = "foo", actual = ":bar")`,
		"listed alias":  `[f(name = "foo", actual = ":bar") for f in [alias]]`,
		"added to":      `N = "f"` + "\n" + `N += "oo"` + "\n" + `rattle_library(name = N, proved = False)`,
		"named macro":   `load(":x.bzl", "mk")` + "\n" + `mk(name = "bar")`,
		"macro as len":  `load(":x.bzl", len = "mk")` + "\n" + `len("foo")`,
		"escaped load":  `load("@rattle//bazel:rules.bzl", rl = "rattle\x5flibrary")` + "\n" + `rl("foo")`,
	} {
		out := claimed(t, map[string]string{
			rootBuild:         rulesLoad + root + "\n",
			libFile:           source,
			macroFile:         "def mk(n):\n    rattle_library(name = n)\n",
			deepBuild:         rulesLoad + `rattle_library(name = "foo")`,
			deepLib:           source,
			"good/BUILD":      rulesLoad + `rattle_library(name = "good")`,
			"good/src/lib.rt": source,
		})
		if slices.Contains(out.got, "deep:foo") {
			t.Errorf("%s: %v %s", form, out.got, out.warnings)
		}

		if !strings.Contains(out.warnings, `"BUILD.bazel" line `) &&
			!strings.Contains(out.warnings, `macroFile`) {
			t.Errorf("%s: warnings %s", form, out.warnings)
		}
	}
}

func TestPackageClaimsNothingBelowAHiddenMacro(t *testing.T) {
	t.Parallel()

	const declares = rulesLoad + "def mk(n):\n    rattle_library(name = n)\n"

	for form, tree := range map[string]map[string]string{
		"nested module": {
			rootBuild:        `load("//v:x.bzl", "mk")` + "\n" + `mk("foo")`,
			"v/MODULE.bazel": "",
			"v/BUILD":        "",
			"v/x.bzl":        declares,
		},
		"missing file": {rootBuild: `load("//v:x.bzl", "mk")` + "\n" + `mk("foo")`},
		"other repository": {
			rootBuild: `load("@//:x.bzl", "mk")` + "\n" + `mk("foo")`,
			macroFile: `load("@other//:y.bzl", "lib")` + "\ndef mk(n):\n    lib(n)\n",
		},
		"loaded file": {
			rootBuild:     `load(":x.bzl", "mk")` + "\n" + `mk("foo")`,
			macroFile:     `load("//v:sub/y.bzl", "mk")` + "\n",
			"v/BUILD":     "",
			"v/sub/y.bzl": `load(":z.bzl", "mk")` + "\n",
			"v/z.bzl":     declares,
		},
		"alias": {
			rootBuild: `load(":x.bzl", "mk")` + "\n" + `mk("foo")`,
			macroFile: "def mk(n):\n    native.alias(name = n, actual = \":bar\")\n",
		},
		"rule of its own": {
			rootBuild: `load(":x.bzl", "mk")` + "\n" + `mk(name = "foo", to = ":bar")`,
			macroFile: `load("@rattle//bazel:rules.bzl", "CrateInfo")` + "\n",
		},
	} {
		all := map[string]string{
			deepBuild: rulesLoad + `rattle_library(name = "foo")`,
			deepLib:   source,
		}
		maps.Copy(all, tree)

		out := claimed(t, all)
		if out.got != nil || !strings.Contains(out.warnings, `"BUILD.bazel" line 2`) {
			t.Errorf("%s: %v %s", form, out.got, out.warnings)
		}
	}
}

func TestPackageKeepsClaimsBesideAnUnreadName(t *testing.T) {
	t.Parallel()

	const unread = rulesLoad + `rattle_library(name = "f".upper())`

	for rel, want := range map[string][]string{
		"BUILD":            nil,
		"deep/BUILD":       {lowLib},
		"deep/low/BUILD":   {lowLib},
		"other/BUILD":      {lowestLib},
		"elsewhere/BUILD":  {lowestLib, lowLib},
		"tests/deep/BUILD": {lowestLib, lowLib},
	} {
		out := claimed(t, map[string]string{
			rel:                      unread,
			"deep/low/er/BUILD":      rulesLoad + `rattle_library(name = "foo")`,
			"deep/low/er/src/lib.rt": source,
			"other/low/BUILD":        rulesLoad + `rattle_library(name = "low")`,
			"other/low/src/lib.rt":   source,
		})
		if !slices.Equal(out.got, want) {
			t.Errorf("%s: %v %s", rel, out.got, out.warnings)
		}
	}
}

func TestPackageSaysWhatToChange(t *testing.T) {
	t.Parallel()

	out := claimed(t, map[string]string{
		aBuild:  rulesLoad + `rattle_library(name = "a", proved = False)`,
		aSource: source,
		bBuild: `load("@rules_rust//rust:defs.bzl", "rust_library")` + "\n" +
			rulesLoad + `rattle_library(name = "b")`,
		bSource: source,
	})
	for _, want := range []string{
		"set proved = True", bBuild, "@rules_rust", "move what needs that to a BUILD file",
	} {
		if !strings.Contains(out.warnings, want) {
			t.Errorf("%q is not in %s", want, out.warnings)
		}
	}
}

func TestPackageKeepsClaimsBelowAReadName(t *testing.T) {
	t.Parallel()

	for form, root := range map[string]string{
		"constant":     `N = "bar"` + "\n" + `rattle_library(name = N, proved = False, deps = [d for d in []])`,
		"alias to it":  `alias(name = "foo", actual = "//deep:foo")`,
		"other target": `filegroup(name = "f" + "g", srcs = [x for x in []])`,
		"named macro":  `load(":x.bzl", "mk")` + "\n" + `mk(name = "bar")`,
		"plain macro":  `load("@//:x.bzl", "mk")` + "\n" + `mk("bar")`,
		"C library": `load("@rules_cc//cc:cc_library.bzl", "cc_library")` + "\n" +
			`cc_library(name = "b".upper())`,
	} {
		out := claimed(t, map[string]string{
			rootBuild: rulesLoad + root + "\n",
			libFile:   source,
			macroFile: "def mk(name):\n    pass\n",
			deepBuild: rulesLoad + `rattle_library(name = "foo")`,
			deepLib:   source,
		})
		if !slices.Equal(out.got, []string{"deep:foo"}) {
			t.Errorf("%s: %v %s", form, out.got, out.warnings)
		}
	}
}

func TestPackageClaimsNoLibraryBesideAStandIn(t *testing.T) {
	t.Parallel()

	const lib = rulesLoad + `rattle_library(name = "b"`

	for why, tree := range map[string]map[string]string{
		"rules_rust": {
			bBuild: lib + ")\n" + `load("@rules_rust//rust:defs.bzl", "rust_library")`,
		},
		`"//:src/table.txt"`: {
			bBuild:            lib + ")\n" + `genrule(name = "g", outs = ["//:src/table.txt"])`,
			"b/src/table.txt": "1",
		},
		`"table.txt"`: {
			bBuild: lib + `, srcs = glob(["src/**", "*.txt"]))` + "\n" +
				`genrule(name = "g", outs = ["table.txt"])`,
			"b/table.txt": "1",
		},
	} {
		all := map[string]string{
			aBuild:  rulesLoad + `rattle_library(name = "a")`,
			aSource: source,
			bSource: source,
		}
		maps.Copy(all, tree)

		out := claimed(t, all)
		if !slices.Equal(out.got, []string{"a:a"}) || !strings.Contains(out.warnings, why) {
			t.Errorf("%s: %v %s", why, out.got, out.warnings)
		}
	}
}
