package claims_test

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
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
		"output over a source": plain + dep +
			`[rattle_binary(name = "src/" + n + ".rt")` + each,
		"test output over a source": plain + dep +
			`[rattle_test(name = "src/" + n + ".rt", crate = ":csv")` + each,
		"condition": plain + dep + `[rattle_binary(name = n) for n in ["a"] if n]`,
		"long list of tests": plain + dep + `[rattle_test(name = n, crate = ":csv") for n in [` +
			strings.Repeat(`"a",`, 200_000) + `]]`,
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

// testsOf is what a package claims with these rattle_test statements beside its library.
func testsOf(t *testing.T, tests string) []string {
	t.Helper()

	bundle, err := claims.Package(files(t, map[string]string{
		rootBuild: rulesLoad + `rattle_library(name = "csv")` + "\n" + tests + "\n",
		libFile:   source,
	}))
	if err != nil {
		return nil
	}

	out := []string{fmt.Sprint(bundle.Properties, len(bundle.Warnings))}
	for index := range bundle.Libraries {
		plan := &bundle.Libraries[index]
		out = append(out, fmt.Sprint(plan.Library, plan.Tests, plan.Properties, plan.Unproved))
	}

	return out
}

func writtenOut(args string, items []string) string {
	out := make([]string, 0, len(items))

	for _, item := range items {
		out = append(out, "rattle_test("+strings.NewReplacer(
			"name = n", `name = "`+item+`"`,
			"+ n", `+ "`+item+`"`,
			"[n]", `["`+item+`"]`,
			", n]", `, "`+item+`"]`,
			"const_eval = n", `const_eval = "`+item+`"`,
		).Replace(args)+")")
	}

	return strings.Join(out, "\n")
}

func TestPackageReadsTestsOfAComprehensionAsWrittenOut(t *testing.T) {
	t.Parallel()

	for form, one := range map[string]struct {
		args    string
		items   []string
		claimed bool
	}{
		"names":             {`name = n, crate = ":csv"`, []string{"a", "b"}, true},
		"not proved":        {`name = n, crate = ":csv", proved = False`, []string{"a"}, true},
		"name of a library": {`name = n, crate = ":csv"`, []string{"csv"}, true},
		"computed library name": {
			`name = "cs" + n, crate = ":csv", proved = False`, []string{"v"}, true,
		},
		"computed crate": {`name = n + "_test", crate = ":" + n`, []string{"absent", "csv"}, true},
		"tags and const_eval": {
			`name = n, crate = ":csv", tags = ["manual", n], const_eval = False`, []string{"a"}, true,
		},
		"a tag refused among others": {
			`name = n, crate = ":csv", tags = [n]`, []string{"manual", "local"}, false,
		},
		"a string as const_eval": {
			`name = n, crate = ":csv", const_eval = n`, []string{"True"}, false,
		},
		"axioms": {`name = n, crate = ":csv", axioms = [n]`, []string{"ax"}, false},
	} {
		got := testsOf(t, "[rattle_test("+one.args+`) for n in ["`+
			strings.Join(one.items, `", "`)+`"]]`)
		want := testsOf(t, writtenOut(one.args, one.items))

		if (want != nil) != one.claimed || !slices.Equal(got, want) {
			t.Errorf("%s: %v, written out %v", form, got, want)
		}
	}
}
