package claims_test

import (
	"errors"
	"strings"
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
