package claims_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/recheck"
)

func partly() map[string]string {
	library := func(args string) string {
		return rulesLoad + "rattle_library(" + args + ")\n"
	}

	return map[string]string{
		rootBuild:             library(`name = "learning", proved = False, deps = ["//holdout"]`),
		libFile:               source,
		"holdout/BUILD.bazel": library(`name = "holdout", deps = ["//tools"]`),
		"holdout/src/lib.rt":  source,
		"tools/MODULE.bazel":  "",
		"tools/BUILD.bazel":   library(`name = "tools"`),
		"tools/src/lib.rt":    "",
		"lemmas/Sum.antt":     "pub lemma adds : 1 = 1\n",
	}
}

func TestPackagePartlyProved(t *testing.T) {
	t.Parallel()

	bundle, err := claims.Package(files(t, partly()))
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(bundle.Unproved, []string{"learning::*"}) {
		t.Errorf("unproved %q", bundle.Unproved)
	}

	proved := onlyHoldoutProved(t, bundle.Properties)
	if proved == 0 || proved == len(bundle.Properties) {
		t.Fatalf("%d of %d proved", proved, len(bundle.Properties))
	}

	library, err := claims.Library(t.TempDir(), bundle.Properties)
	if err != nil || library != "holdout" {
		t.Errorf("library %q, %v", library, err)
	}

	checkedPartly(t, &bundle)
}

func onlyHoldoutProved(t *testing.T, props []claims.Property) int {
	t.Helper()

	proved := 0

	for _, prop := range props {
		if strings.HasPrefix(prop.Covers, "holdout") {
			if prop.Status != stateProved || prop.Scope != "" {
				t.Errorf("holdout: %+v", prop)
			}

			proved++

			continue
		}

		if prop.Status != stateAssumed || prop.Scope != "not proved: learning sets proved = False" {
			t.Errorf("learning: %+v", prop)
		}
	}

	return proved
}

// A claim that says an unproved library is proved differs from the check.
func checkedPartly(t *testing.T, bundle *claims.Bundle) {
	t.Helper()

	statuses := make([]recheck.Status, 0, len(bundle.Libraries))

	for idx := range bundle.Libraries {
		statuses = append(statuses, recheck.BazelStatuses(&bundle.Libraries[idx])...)
	}

	outcome, checked, err := recheck.Check(bundle.Properties, statuses)
	if err != nil || outcome != recheck.Match || recheck.AllProved(checked) {
		t.Errorf("check: %q, %v", outcome, err)
	}

	forged := slices.Clone(bundle.Properties)
	for idx := range forged {
		forged[idx].Status, forged[idx].Scope = stateProved, ""
	}

	outcome, checked, err = recheck.Check(forged, statuses)
	if err != nil || outcome != recheck.Differ {
		t.Errorf("forged: %q, %v", outcome, err)
	}

	for idx, prop := range checked {
		if prop.Proved != strings.HasPrefix(forged[idx].Covers, "holdout") {
			t.Errorf("forged %s: proved %v", prop.Name, prop.Proved)
		}
	}
}

func TestPackageRefusesPartlyProved(t *testing.T) {
	t.Parallel()

	none := partly()
	none["holdout/BUILD.bazel"] = strings.ReplaceAll(
		none["holdout/BUILD.bazel"], `name = "holdout"`, `name = "holdout", proved = False`,
	)

	above := partly()
	above["holdout/BUILD.bazel"] = rulesLoad + `rattle_library(name = "holdout", deps = ["//:learning"])`

	for want, all := range map[string]map[string]string{
		"nothing is proved":        none,
		"is proved but depends on": above,
		"a proved library cannot depen": {
			aBuild:            rulesLoad + `rattle_library(name = "a", deps = ["//b/c:c"])`,
			"b/MODULE.bazel":  "",
			"b/c/BUILD.bazel": rulesLoad + `rattle_library(name = "c", proved = False)`,
		},
	} {
		_, err := claims.Package(files(t, all))
		if !errors.Is(err, claims.ErrRefused) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}

	_, err := claims.Locate(files(t, partly()), "learning")
	if !errors.Is(err, claims.ErrRefused) {
		t.Errorf("located: %v", err)
	}
}

func TestPackageTakesTheFrontLogic(t *testing.T) {
	t.Parallel()

	const logic = `, logic = "@rattle//compiler:front_logic"`

	library := func(args string) string {
		return rulesLoad + "rattle_library(" + args + logic + ")\n"
	}
	dir := files(t, map[string]string{
		rootBuild:             library(`name = "parallel", deps = ["//inplace"]`),
		libFile:               source,
		"inplace/BUILD.bazel": library(`name = "inplace"`),
		"inplace/src/lib.rt":  strings.ReplaceAll(source, "blocks_for", "place"),
	})

	bundle, err := claims.Package(dir)
	if err != nil || len(bundle.Libraries) != 2 {
		t.Fatalf("%+v, %v", bundle.Libraries, err)
	}
}
