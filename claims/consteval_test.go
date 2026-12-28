package claims_test

import (
	"slices"
	"strings"
	"testing"
)

func TestPackageTakesConstEvalOfATestOnlyAsABool(t *testing.T) {
	t.Parallel()

	const library = `rattle_library(name = "csv", const_eval = True)` + "\n"

	test := func(value string) string {
		return library + `rattle_test(name = "t", crate = ":csv", const_eval = ` + value + ")\n"
	}
	build := func(text string) outcome {
		return claimed(t, map[string]string{rootBuild: rulesLoad + text, libFile: source})
	}

	for form, text := range map[string]string{
		"true":    test("True"),
		"false":   test("False"),
		"library": library,
		"binary":  library + `rattle_binary(name = "b", const_eval = True)` + "\n",
	} {
		out := build(text)
		if !slices.Equal(out.got, []string{":csv"}) {
			t.Errorf("%s: %v %s", form, out.got, out.warnings)
		}
	}

	for form, text := range map[string]string{
		"variable":           `V = "True"` + "\n" + test("V"),
		"chosen by a select": test(`select({"//conditions:default": True})`),
		"string":             test(`"True"`),
		"a number":           test("1"),
		"list":               test("[]"),
	} {
		out := build(text)
		if len(out.got) != 0 || !strings.Contains(out.warnings, "sets const_eval") {
			t.Errorf("%s: %v %s", form, out.got, out.warnings)
		}
	}

	out := build(library +
		`[rattle_test(name = n, crate = ":csv", const_eval = True) for n in ["t"]]` + "\n")
	if len(out.got) != 0 || !strings.Contains(out.warnings, `"BUILD.bazel" line `) {
		t.Errorf("comprehension: %v %s", out.got, out.warnings)
	}
}
