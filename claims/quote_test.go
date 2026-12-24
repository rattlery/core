package claims_test

import (
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
)

func TestWarningsShowTextAsItIsWritten(t *testing.T) {
	t.Parallel()

	for name, row := range map[string]struct {
		build, want string
	}{
		"escaped load": {
			build: rulesLoad + `load("@\163rc//:x.bzl", "mk")` + "\n" + plainB,
			want:  `it loads from "@\163rc//:x.bzl", which`,
		},
		"quote in a name": {
			build: rulesLoad + `rattle_library(name = 'b" is proved "', axioms = ["x"])`,
			want:  `the rattle_library "b' is proved '" is not claimed`,
		},
		"curly quote in a name": {
			build: rulesLoad + "rattle_library(name = \"b\u201d is proved\", axioms = [\"x\"])",
			want:  `the rattle_library "b' is proved" is not claimed`,
		},
		"text that turns around": {
			build: rulesLoad + "rattle_library(name = \"b\u202e\", axioms = [\"x\"])",
			want:  "the rattle_library \"b\uFFFD\" is not claimed",
		},
	} {
		got, err := claims.Package(files(t, map[string]string{
			aBuild: rulesLoad + `rattle_library(name = "a")`, aSource: source,
			bBuild: row.build, bSource: source,
		}))

		all := strings.Join(got.Warnings, "\n")
		if err != nil || !strings.Contains(all, row.want) {
			t.Errorf("%s: %v, warnings %s", name, err, all)
		}
	}
}
