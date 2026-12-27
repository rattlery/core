package recheck_test

import (
	"slices"
	"testing"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/recheck"
)

func TestStandardBuild(t *testing.T) {
	t.Parallel()

	got := recheck.StandardTargets(&claims.Plan{
		Unchecked:  nil,
		Library:    "std",
		Package:    "library/std",
		Tests:      nil,
		Properties: nil,
		Unproved:   nil,
		Axioms:     nil,
	})
	if !slices.Equal(got, []string{"@rattle//library/std:std"}) {
		t.Errorf("targets %v", got)
	}

	const goals = "error: `f` has goals that proofs/ doesn't answer\n"

	cases := map[string]bool{
		"@@rattle+//library/std:std": true,
		"@rattle//library/std:std":   true,
		"//library/std:std":          true,
		"@@other+//library/std:std":  false,
	}

	for label, refused := range cases {
		stderr := "ERROR: /w/BUILD.bazel:1:1: Checking the theorem of " + label +
			" failed: (Exit 1): rattle\n" + goals
		if recheck.StandardRefused(1, stderr) != refused {
			t.Errorf("%s: want %v", label, refused)
		}
	}

	if recheck.BazelRefused(1, "ERROR: x: Checking the theorem of @@rattle+//library/std:std "+
		"failed: (Exit 1): rattle\n"+goals) {
		t.Error("an ordinary check took a standard label")
	}
}
