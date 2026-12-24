package recheck_test

import (
	"fmt"
	"testing"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/recheck"
)

const (
	twoClauses = "pub fn f() ensures { a } ensures { b } {}\n"
	foreign    = "extern \"C\" {\n    pub fn f() ensures { a } ensures { b };\n}\n"
	oneForeign = "extern \"C\" {\n    pub fn f() ensures { d };\n}\n"
	oneOfA     = "impl A {\n    pub fn f() ensures { c } {}\n}\n"
	oneOfB     = "impl B {\n    pub fn f() ensures { d } {}\n}\n"
	openX      = "rattle_library(name = \"demo\", unproved = [\"lemmas-x\"])\n"
	partOfF    = "f.2"
	repeatOfF  = "demo::f.2"
	coversF    = "demo::f"
	secondOfF  = "ensures { b }"
)

// doubtful is a package with two properties that the claim of f.2 fits. The statement is that of
// a proved one.
type doubtful struct {
	texts     map[string]string
	covers    string
	statement string
	doubt     string
}

func fitsBoth(proved, open string) string {
	return fmt.Sprintf(
		"it fits %q, which is proved, and %q, which is not: give the statement it means",
		proved, open,
	)
}

func doubtfuls() map[string]doubtful {
	clause := map[string]string{
		rootBuild: declares("demo"), rootCode: oneOfA + oneForeign + twoClauses,
	}

	return map[string]doubtful{
		"only the lemma is proved": {
			map[string]string{
				rootBuild: ruleLoad + openX, rootCode: "mod lemmas;\n", "src/lemmas.rt": "mod x;\n",
				"src/lemmas/x.rt": twoClauses + oneOfA,
				"lemmas/x.antt":   "pub f : True := by trivial\n",
			},
			"demo::lemmas::x::f", "True := by trivial",
			fitsBoth("demo::lemmas::x::f.2", partOfF),
		},
		"only the repeat is proved": {
			map[string]string{rootBuild: declares("demo"), rootCode: foreign + oneOfA + oneOfB},
			coversF, "ensures { d }", fitsBoth(repeatOfF, partOfF),
		},
		"only the clause is proved": {
			clause, coversF, secondOfF, fitsBoth(partOfF, repeatOfF),
		},
		"only the clause is proved, and no covers": {
			clause, "", secondOfF, fitsBoth(partOfF, repeatOfF),
		},
		"both are proved": {
			map[string]string{rootBuild: declares("demo"), rootCode: twoClauses + oneOfA + oneOfB},
			coversF, secondOfF, "",
		},
	}
}

func TestAClaimInDoubtIsNotProved(t *testing.T) {
	t.Parallel()

	for label, one := range doubtfuls() {
		statuses := statusesOf(t, tree(t, one.texts))
		claim := bare(partOfF)
		claim.Covers = one.covers

		proved, got := stated(t, &claim, statuses)
		if proved != (one.doubt == "") || !proved && got != claim {
			t.Errorf("%s: proved %v, got %+v", label, proved, got)
		}

		doubts, err := recheck.InDoubt([]claims.Property{claim}, statuses)
		if err != nil || len(doubts) != 1 || doubts[0] != one.doubt {
			t.Errorf("%s: %q %v", label, doubts, err)
		}
	}
}

func TestAStatementEndsTheDoubt(t *testing.T) {
	t.Parallel()

	for label, one := range doubtfuls() {
		statuses := statusesOf(t, tree(t, one.texts))
		claim := bare(partOfF)
		claim.Covers, claim.Statement = one.covers, one.statement

		doubts, err := recheck.InDoubt([]claims.Property{claim}, statuses)
		if err != nil || doubts[0] != "" {
			t.Errorf("%s: %q %v", label, doubts, err)
		}

		if proved, got := stated(t, &claim, statuses); !proved || got.Statement != one.statement {
			t.Errorf("%s: proved %v, got %+v", label, proved, got)
		}
	}
}

func TestInDoubtTakesWhatJudgeDoes(t *testing.T) {
	t.Parallel()

	_, err := recheck.InDoubt(nil, nil)
	if err == nil {
		t.Error("no claims are taken")
	}
}
