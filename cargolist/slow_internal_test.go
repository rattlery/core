package cargolist

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// Far above what a loaded machine needs, and far below what reading every call to its end took.
const mostTime = 30 * time.Second

func TestDeepModule(t *testing.T) { //nolint:paralleltest // it is timed
	const calls = 80000

	module := "bazel_dep(name = \"rattle\")\n"
	deep := module + strings.Repeat("a(", calls)
	start := time.Now()

	for name, text := range map[string]string{
		"closed":           deep + strings.Repeat(")", calls),
		"open":             deep,
		"closed too often": module + strings.Repeat(")", calls) + strings.Repeat("a(", calls/2),
	} {
		out := listOne(t, thing, keeping{}, SignedArchive(t, thing, version, "A sample.", nil,
			map[string]string{buildFile: oneLibrary, libRattle: "", moduleFile: text}))
		if out.Hold == nil || out.Hold.Rule.Row != RowBuildFile || out.Added != "" {
			t.Errorf("%s: %+v %v", name, out, out.Hold)
		}

		err := checkRattleRepo([]byte(text))
		if !errors.Is(err, errCheck) {
			t.Errorf("%s, the check: %v", name, err)
		}
	}

	if took := time.Since(start); took > mostTime {
		t.Errorf("took %s", took)
	}
}

func TestQuotes(t *testing.T) { //nolint:paralleltest // it is timed
	start := time.Now()

	for _, unit := range []string{"'", "'\\", "' "} {
		for _, deps := range []string{"", ", deps = [\"@rattle//library/std\"]"} {
			out := listOne(
				t,
				thing,
				keeping{},
				SignedArchive(t, thing, version, "A sample.", nil, map[string]string{
					buildFile: loadRules + "rattle_library(name = \"thing\"" + deps + ")\n",
					libRattle: filled("", unit, ""),
				}),
			)
			if out.Added == "" {
				t.Errorf("%q: %v %v", unit, out.Hold, out.Err)
			}
		}
	}

	if took := time.Since(start); took > mostTime {
		t.Errorf("took %s", took)
	}
}
