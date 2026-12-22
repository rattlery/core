package claims_test

import (
	"testing"

	"github.com/rattlery/core/claims"
)

func TestPackageTakesATestThatRepeatsItsLibrary(t *testing.T) {
	t.Parallel()

	target := func(name, args string) string {
		return rulesLoad + "rattle_library(name = \"" + name + "\"" + args + ")\n" +
			"rattle_test(name = \"t\", crate = \":" + name + "\"" + args + ")\n"
	}

	_, err := claims.Package(files(t, map[string]string{
		"a/BUILD.bazel": target("a", `, logic = "@rattle//compiler:front_logic"`),
		"a/src/lib.rt":  source,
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
