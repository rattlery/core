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
	} {
		out := claimed(t, map[string]string{
			rootBuild:         rulesLoad + root + "\n",
			libFile:           source,
			"x.bzl":           "def mk(n):\n    rattle_library(name = n)\n",
			deepBuild:         rulesLoad + `rattle_library(name = "foo")`,
			deepLib:           source,
			"good/BUILD":      rulesLoad + `rattle_library(name = "good")`,
			"good/src/lib.rt": source,
		})
		if slices.Contains(out.got, "deep:foo") {
			t.Errorf("%s: %v %s", form, out.got, out.warnings)
		}

		if !strings.Contains(out.warnings, `"BUILD.bazel" line `) &&
			!strings.Contains(out.warnings, `"x.bzl"`) {
			t.Errorf("%s: warnings %s", form, out.warnings)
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
	} {
		out := claimed(t, map[string]string{
			rootBuild: rulesLoad + root + "\n",
			libFile:   source,
			"x.bzl":   "def mk(name):\n    pass\n",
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
		"rules_cc": {
			bBuild: lib + ")\n" + `load("@rules_cc//cc:cc_library.bzl", "cc_library")`,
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
			aBuild:         rulesLoad + `rattle_library(name = "a")`,
			aSource:        source,
			"b/src/lib.rt": source,
		}
		maps.Copy(all, tree)

		out := claimed(t, all)
		if !slices.Equal(out.got, []string{"a:a"}) || !strings.Contains(out.warnings, why) {
			t.Errorf("%s: %v %s", why, out.got, out.warnings)
		}
	}
}
