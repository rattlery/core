package recheck_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/recheck"
)

const (
	bazelCrate   = "csv"
	provedStatus = "proved"
)

func TestBazelRecipe(t *testing.T) {
	t.Parallel()

	module := "module(name = \"recheck\", version = \"0.0.0\")\n\nbazel_dep(name = \"rattle\")\n" +
		"bazel_dep(name = \"rules_cc\", version = \"0.2.18\")\n" +
		"bazel_dep(name = \"rules_python\", version = \"1.7.0\")\n" +
		"bazel_dep(name = \"rules_shell\", version = \"0.8.0\")\n" +
		"local_path_override(module_name = \"rattle\", path = \"/opt/rattle\")\n"
	if got := string(recheck.BazelModule("/opt/rattle")); got != module {
		t.Fatalf("module %q", got)
	}

	rc := "build --incompatible_strict_action_env\nbuild --sandbox_default_allow_network=false\n" +
		"build --repository_cache=/c/repo\nbuild --repo_contents_cache=\ntest --test_output=errors\n"
	if got := string(recheck.BazelRC("/c/repo")); got != rc {
		t.Fatalf("rc %q", got)
	}

	plan := claims.Plan{
		Unchecked: nil,
		Library:   bazelCrate, Package: "coilcsv", Tests: []string{"csv_test"},
		Properties: []claims.Property{
			{
				Name:      "safe",
				Status:    provedStatus,
				Says:      "s",
				Scope:     "sc",
				Covers:    bazelCrate,
				Statement: "st",
			},
		},
		Unproved: nil, Axioms: nil,
	}
	command := recheck.BazelCommand(
		"/out",
		recheck.BazelVerb(&plan),
		recheck.BazelTargets(&plan)...)
	want := []string{
		"bazel", "--batch", "--nohome_rc", "--nosystem_rc", "--output_user_root=/out", "test",
		"//coilcsv:csv", "//coilcsv:csv_test",
	}

	if !slices.Equal(command, want) {
		t.Fatalf("command %q", command)
	}

	statuses := recheck.BazelStatuses(&plan)

	want2 := recheck.Status{
		Name:      "safe",
		Status:    acceptedState,
		Says:      "s",
		Scope:     "sc",
		Covers:    bazelCrate,
		Statement: "st",
	}
	if !slices.Equal(statuses, []recheck.Status{want2}) {
		t.Fatalf("statuses %v", statuses)
	}
}

func TestAnOpenPropertyKeepsItsStatus(t *testing.T) {
	t.Parallel()

	open := claims.Property{
		Name: "f", Status: "assumed", Says: "", Scope: "", Covers: bazelCrate, Statement: "",
	}

	statuses := recheck.BazelStatuses(&claims.Plan{
		Unchecked: nil,
		Library:   bazelCrate, Package: "", Tests: nil, Properties: []claims.Property{open},
		Unproved: nil, Axioms: nil,
	})
	if len(statuses) != 1 || statuses[0].Status != open.Status {
		t.Errorf("got %v", statuses)
	}

	props, _, err := recheck.Judge([]claims.Property{open}, statuses)
	if err != nil || props[0].Proved {
		t.Errorf("got %v %v", props, err)
	}
}

func TestJudgeWantsWhatTheSourceSays(t *testing.T) {
	t.Parallel()

	source := claims.Property{
		Name: "f", Status: provedStatus, Says: "s", Scope: "", Covers: "csv::f",
		Statement: "ensures { result }",
	}
	statuses := recheck.BazelStatuses(&claims.Plan{
		Unchecked: nil,
		Library:   bazelCrate, Package: "", Tests: nil, Properties: []claims.Property{source},
		Unproved: nil, Axioms: nil,
	})

	for name, change := range map[string]func(*claims.Property){
		"covers":    func(p *claims.Property) { p.Covers = "csv::anything" },
		"statement": func(p *claims.Property) { p.Statement = "ensures { the_moon }" },
		"scope":     func(p *claims.Property) { p.Scope = "assumes nothing" },
		"says":      func(p *claims.Property) { p.Says = "Never leaks" },
		"nothing":   func(*claims.Property) {},
		"no text": func(p *claims.Property) {
			p.Says, p.Covers, p.Statement = "", "", ""
		},
	} {
		claim := source
		change(&claim)

		props, _, err := recheck.Judge([]claims.Property{claim}, statuses)
		if err != nil || props[0].Proved != (name == "nothing" || name == "no text") {
			t.Errorf("%s: %v %v", name, props, err)
		}
	}
}

func TestUsesBazel(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if !recheck.UsesBazel(dir) {
		t.Fatal("a folder antt cannot open is for Bazel")
	}

	err := os.WriteFile(filepath.Join(dir, "antt-project.json"), []byte("{}"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	if recheck.UsesBazel(dir) {
		t.Fatal("an antt project is for antt")
	}
}

// The outputs marked recorded come from a checker's log of a real run. The others are written from
// Rattle's and Bazel's source.
func TestBazelRefused(t *testing.T) {
	t.Parallel()

	step := func(name, label, code string) string {
		return "ERROR: /tmp/ws/BUILD.bazel:3:15: Checking the " + name + " of " + label +
			" failed: (" + code + "): rattle failed: error executing Rattle command\n"
	}
	theorem := step("theorem", "//:demo", "Exit 1")
	unanswered := "error: `f` has goals that proofs/ doesn't answer\n --> src/lib.rt:1:4\n" +
		"    goal returns, line 1\n\nfound 1 error\n"
	tactic := "error: `g` has goals that its tactic doesn't prove\n --> src/lib.rt:2:4\n"
	rejected := "error: type mismatch\n --> proofs/Lib.antt:4:7\n"

	tests := map[string]struct {
		stderr string
		exit   int
		want   bool
	}{
		"written: open goals":   {theorem + unanswered, 1, true},
		"written: tactic fails": {theorem + tactic, 1, true},
		"written: in contracts": {step("contracts", "//a/b:c", "Exit 1") + unanswered, 1, true},
		"written: test crate": {
			step("theorem", "//:demo.tests", "Exit 1") + unanswered,
			1,
			true,
		},
		"written: tail cut short": {unanswered, 1, false},
		"written: hand proof":     {theorem + rejected, 1, false},
		"written: compile step":   {step("bodies", "//:demo", "Exit 1") + unanswered, 1, false},
		"written: toolchain": {
			step("theorem", "@rattle//library/core:core", "Exit 1") + unanswered,
			1,
			false,
		},
		"written: memory killed": {step("theorem", "//:demo", "Exit 137") + unanswered, 1, false},
		"written: test failed":   {theorem + unanswered, 3, false},
		"written: quoted in source": {
			theorem + "error: mismatched types\n1 | // error: `f` has goals that proofs/ doesn't answer\n",
			1,
			false,
		},
		"recorded: killed build": {
			"[65 / 92] Checking the theorem of @rattle//library/core:core; 25s linux-sandbox ... " +
				"(6 actions, 4 running)\n",
			-1, false,
		},
	}

	for name, test := range tests {
		if got := recheck.BazelRefused(test.exit, test.stderr); got != test.want {
			t.Errorf("%s: BazelRefused = %t", name, got)
		}
	}
}

func TestBazelBuildsAPackageWithoutTests(t *testing.T) {
	t.Parallel()

	if got := recheck.BazelVerb(new(claims.Plan)); got != "build" {
		t.Fatalf("verb %q", got)
	}
}
