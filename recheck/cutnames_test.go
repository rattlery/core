package recheck_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/recheck"
)

const (
	secondName = "two"
	ruleLoad   = "load(\"@rattle//bazel:rules.bzl\", \"rattle_library\")\n"
	oneBuild   = "one/BUILD"
	oneSource  = "one/src/lib.rt"
	twoBuild   = "two/BUILD"
	twoSource  = "two/src/lib.rt"
)

func declares(name string) string {
	return ruleLoad + "rattle_library(name = \"" + name + "\")\n"
}

func unmarked(name string) string {
	return "pub fn " + name + "() -> u8 ensures { result ≡ 1 } { 1 }\n"
}

func marked(name string) string { return "#[total]\n" + unmarked(name) }

func tree(t *testing.T, texts map[string]string) string {
	t.Helper()

	dir := t.TempDir()

	for name, text := range texts {
		path := filepath.Join(dir, filepath.FromSlash(name))

		err := os.MkdirAll(filepath.Dir(path), 0o700)
		if err == nil {
			err = os.WriteFile(path, []byte(text), 0o600)
		}

		if err != nil {
			t.Fatal(err)
		}
	}

	return dir
}

func statusesOf(t *testing.T, dir string) []recheck.Status {
	t.Helper()

	bundle, err := claims.Package(dir)
	if err != nil {
		t.Fatal(err)
	}

	statuses := make([]recheck.Status, 0, len(bundle.Properties))

	for idx := range bundle.Libraries {
		statuses = append(statuses, recheck.BazelStatuses(&bundle.Libraries[idx])...)
	}

	return statuses
}

func TestLongNamesKeepTheirProofBesideAnotherLibrary(t *testing.T) {
	t.Parallel()

	for _, size := range []int{187, 188, 189, 193, 194, 195, 199, 200, 201, 300} {
		code := marked(strings.Repeat("a", size))
		dir := tree(t, map[string]string{
			oneBuild: declares(covered), twoBuild: declares(secondName), twoSource: code,
			oneSource: "impl A { " + code + "}\nimpl B { " + code + "}\n",
		})

		alone, err := claims.Bazel(filepath.Join(dir, covered))
		if err != nil {
			t.Fatal(err)
		}

		verdict, props, err := recheck.Check(alone.Properties, statusesOf(t, dir))
		if err != nil || verdict != recheck.Match || !recheck.AllProved(props) || len(props) != 5 {
			t.Errorf("%d bytes: %v %v %v", size, verdict, props, err)
		}
	}
}

func TestALongNameFromBeforeModulesIsMet(t *testing.T) {
	t.Parallel()

	name := strings.Repeat("a", 190)
	dir := tree(t, map[string]string{
		"BUILD":      declares("demo"),
		"src/lib.rt": "mod x;\nmod y;\n",
		"src/x.rt":   marked(name),
		"src/y.rt":   marked(name),
	})

	claim := claims.Property{
		Name:      name + " total",
		Status:    provedStatus,
		Says:      "Never panics and always ends",
		Scope:     "",
		Covers:    "demo::x::" + name,
		Statement: "#[total]",
	}

	verdict, _, err := recheck.Check([]claims.Property{claim}, statusesOf(t, dir))
	if err != nil || verdict != recheck.Match {
		t.Errorf("%v %v", verdict, err)
	}
}

func TestALongNameNeverTakesTheProofOfAnother(t *testing.T) {
	t.Parallel()

	stem, deep := strings.Repeat("a", 188), strings.Repeat("m", 30)
	open, proved := stem+"x", stem+"y"

	statuses := statusesOf(t, tree(t, map[string]string{
		oneBuild:                  declares(covered),
		twoBuild:                  declares(secondName),
		twoSource:                 marked(open) + marked(proved),
		oneSource:                 "mod " + deep + ";\n",
		"one/src/" + deep + ".rt": unmarked(open) + marked(proved),
	}))

	covers := ""

	for _, stat := range statuses {
		if strings.HasPrefix(stat.Covers, "one::"+deep) {
			covers = stat.Covers
		}
	}

	claim := func(name, covers string) claims.Property {
		return claims.Property{
			Name: name, Status: provedStatus, Says: "", Scope: "", Covers: covers, Statement: "",
		}
	}

	for label, one := range map[string]struct {
		claim claims.Property
		want  bool
	}{
		"its own proof":         {claim(proved+" total", covers), true},
		"the unmarked function": {claim(open+" total", covers), false},
		"another library's":     {claim(open+" total", "one::"+deep), false},
		"covers left out":       {claim(proved+" total", ""), false},
		"a repeat there is not": {claim(proved+" total.2", covers), false},
		"the start of a name":   {claim(stem+" total", covers), false},
	} {
		props, _, err := recheck.Judge([]claims.Property{one.claim}, statuses)
		if err != nil || props[0].Proved != one.want {
			t.Errorf("%s: %v %v", label, props, err)
		}
	}
}
