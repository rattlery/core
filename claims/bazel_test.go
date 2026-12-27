package claims_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/rattlery/core/claims"
)

const build = `load("@rattle//bazel:rules.bzl", "rattle_library", "rattle_test")

rattle_library(
    name = "sha1",
    unproved = ["extra"],
    axioms = ["Prim.Axiom.lem"],
)

rattle_test(
    name = "sha1_test",
    crate = ":sha1",
)
`

const source = `
#[total]
fn blocks_for(n: u64) -> u64
    requires { n <= 10 }
    ensures { n <= result }
{ n }
`

func write(t *testing.T, path, text string) {
	t.Helper()

	err := os.MkdirAll(filepath.Dir(path), 0o750)
	if err == nil {
		err = os.WriteFile(path, []byte(text), 0o600)
	}

	if err != nil {
		t.Fatal(err)
	}
}

func TestBazelPlan(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	write(t, filepath.Join(dir, "BUILD.bazel"), build)
	write(t, filepath.Join(dir, "src", "lib.rt"), source)

	plan, err := claims.Bazel(dir)
	if err != nil {
		t.Fatal(err)
	}

	if plan.Library != "sha1" || !slices.Equal(plan.Tests, []string{"sha1_test"}) {
		t.Fatalf("plan %+v", plan)
	}

	if !slices.Equal(plan.Unproved, []string{"extra"}) ||
		!slices.Equal(plan.Axioms, []string{"Prim.Axiom.lem"}) {
		t.Fatalf("plan %+v", plan)
	}

	for _, want := range []string{"memory safe, no undefined behaviour", "blocks_for"} {
		if !slices.ContainsFunc(
			plan.Properties,
			func(p claims.Property) bool { return p.Name == want },
		) {
			t.Errorf("missing %q in %v", want, plan.Properties)
		}
	}
}

func TestBazelClaims(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	write(t, filepath.Join(dir, "BUILD.bazel"), build)

	plan, err := claims.Bazel(dir)
	if err != nil {
		t.Fatal(err)
	}

	const hash = "sha256:309f3cbb242242718db444b03c3710fa317ea62b654fb490e943de31e34d021d"

	out, err := plan.Claims(dir, hash)
	if err != nil {
		t.Fatal(err)
	}

	want := `{"rattlec":"rattle sha256:309f3cbb24224271","compiler_hash":"sha256:` +
		`309f3cbb242242718db444b03c3710fa317ea62b654fb490e943de31e34d021d","properties":[` +
		`{"name":"memory safe, no undefined behaviour","status":"assumed","covers":"sha1"}],` +
		`"unproved_modules":["extra"],"axioms":1,"holes":0,"contract_share":0}`
	if string(out) != want {
		t.Errorf("out = %s", out)
	}
}

func TestBazelUnbuilt(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	write(t, filepath.Join(dir, "BUILD.bazel"), build)
	write(t, filepath.Join(dir, "src", "lib.rt"), source)
	write(t, filepath.Join(dir, "lemmas", "Round.antt"), "pub other : ⊤\n")

	plan, err := claims.Bazel(dir)
	if err != nil {
		t.Fatal(err)
	}

	out, err := plan.Unbuilt(
		"sha256:309f3cbb242242718db444b03c3710fa317ea62b654fb490e943de31e34d021d",
	)
	if err != nil {
		t.Fatal(err)
	}

	var got claims.Claims

	err = json.Unmarshal(out, &got)
	if err != nil {
		t.Fatal(err)
	}

	proved := func(p claims.Property) bool { return p.Status != stateAssumed }
	if len(got.Properties) != 4 || slices.ContainsFunc(got.Properties, proved) {
		t.Errorf("out = %s", out)
	}
}

func TestBazelRefusesHiddenValues(t *testing.T) {
	t.Parallel()

	const loaded = `load("@rattle//bazel:rules.bzl", "rattle_library")` + "\n"

	library := func(attrs string) string {
		return loaded + `rattle_library(name = "sha1", ` + attrs + ")\n"
	}

	for name, text := range map[string]string{
		"single quoted unknown": library("unproved = ['bad'] + MORE"),
		"name":                  library("unproved = OPEN"),
		"unknown function":      library(`unproved = sorted(["bad"])`),
		"not a list":            library(`unproved_tests = "bad"`),
		"axioms":                library("axioms = AXIOMS"),
		"deps":                  library(`deps = select({})`),
		"computed srcs":         library(`srcs = glob(["*.rt"], exclude = CLI)`),
		"added to a glob":       library(`srcs = glob(["*.rt"]) + SRCS`),
		"glob in unproved":      library(`unproved = glob(["bad*"])`),
		"twice":                 library(`unproved = [], unproved = ["bad"]`),
		"kwargs":                library("**MORE"),
		"macro":                 "def lib():\n    pass\n" + library(""),
		"renamed load": `load("@rattle//bazel:rules.bzl", rattle_library = "rattle_binary")` +
			"\n" + `rattle_library(name = "sha1")`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			write(t, filepath.Join(dir, "BUILD.bazel"), text)

			_, err := claims.Bazel(dir)
			if !errors.Is(err, claims.ErrBad) {
				t.Errorf("err = %v", err)
			}
		})
	}

	dir := t.TempDir()
	write(t, filepath.Join(dir, "BUILD.bazel"), library("unproved = ['bad'], axioms = ['ax']"))

	plan, err := claims.Bazel(dir)
	if err != nil || !slices.Equal(plan.Unproved, []string{"bad"}) ||
		!slices.Equal(plan.Axioms, []string{"ax"}) {
		t.Errorf("plan %+v, %v", plan, err)
	}
}

func TestBazelDefaultLayout(t *testing.T) {
	t.Parallel()

	const specs = `specs = glob(["specs/**/*.antt", "lemmas/**/*.antt"], allow_empty = True)`

	for attrs, accepted := range map[string]bool{
		specs:                                 true,
		`proofs = glob(["proofs/**/*.antt"])`: true,
		`root = "src/lib.rt", threads = 4, large = True`:       true,
		`root = "src/main.rt"`:                                 false,
		`specs = ["specs/a.antt"]`:                             false,
		`proofs = glob(["proofs/a.antt"])`:                     false,
		`proofs = glob(["proofs/**/*.antt"], exclude = ["a"])`: false,
		`sliced = True`:                                        true,
		`proves_on_build = False`:                              false,
		`needs_type_depth = 9`:                                 true,
		`needs_type_depth = 200`:                               false,
		`uses_core = False`:                                    false,
		`crate_features = ["weak"]`:                            true,
		`crate_features = "weak"`:                              false,
		`proves_on_build = True`:                               true,
		`proves_on_build = "True"`:                             false,
		`proves_on_build = 1`:                                  false,
		`proves_on_build = true`:                               false,
		`proves_on_build = []`:                                 false,
		`proves_on_build = not False`:                          false,
		`proves_on_build = True and False`:                     false,
		`proves_on_build = select({})`:                         false,
		`proves_on_build = True if X else False`:               false,
		`proves_on_build = PROVE`:                              false,
		`crate_root = "src/lib.rt"`:                            false,
	} {
		dir := t.TempDir()
		text := `load("@rattle//bazel:rules.bzl", "rattle_library")` + "\n" +
			`rattle_library(name = "sha1", ` + attrs + ")\n"
		write(t, filepath.Join(dir, "BUILD.bazel"), text)
		write(t, filepath.Join(dir, "src", "lib.rt"), source)

		_, err := claims.Bazel(dir)
		if accepted && err != nil || !accepted && !errors.Is(err, claims.ErrBad) {
			t.Errorf("%s: err = %v", attrs, err)
		}
	}
}

func TestBazelGlobSources(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	write(t, filepath.Join(dir, "BUILD.bazel"), `load("@rattle//bazel:rules.bzl", "rattle_library")
rattle_library(
    name = "sha1",
    srcs = glob(["src/**"], exclude = ["src/twin.rt"], allow_empty = True),
)
`)
	write(t, filepath.Join(dir, "src", "lib.rt"), "mod twin;\n")
	write(t, filepath.Join(dir, "src", "twin.rt"), source)
	write(t, filepath.Join(dir, "src", "twin", "mod.rt"), "")

	plan, err := claims.Bazel(dir)
	if err != nil {
		t.Fatal(err)
	}

	if len(plan.Properties) != 1 {
		t.Errorf("a file that may not be built is claimed: %v", plan.Properties)
	}
}

func TestIsBazel(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	write(t, filepath.Join(dir, "BUILD.bazel"), build)

	if !claims.IsBazel(dir) {
		t.Error("a rattle_library folder is not detected")
	}

	if claims.IsBazel(t.TempDir()) {
		t.Error("an empty folder is detected")
	}
}
