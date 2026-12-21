package recheck_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/recheck"
)

func TestBazelRecipe(t *testing.T) {
	t.Parallel()

	module := "module(name = \"recheck\", version = \"0.0.0\")\n\nbazel_dep(name = \"rattle\")\n" +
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
		Library: "csv", Package: "coilcsv", Tests: []string{"csv_test"}, Names: []string{"safe"},
		Unproved: nil, Axioms: nil,
	}
	command := recheck.BazelCommand("/out", "test", recheck.BazelTargets(&plan)...)
	want := []string{
		"bazel", "--batch", "--nohome_rc", "--nosystem_rc", "--output_user_root=/out", "test",
		"//coilcsv:csv", "//coilcsv:csv_test",
	}

	if !slices.Equal(command, want) {
		t.Fatalf("command %q", command)
	}

	statuses := recheck.BazelStatuses(&plan)
	if !slices.Equal(statuses, []recheck.Status{{Name: "safe", Status: "accepted"}}) {
		t.Fatalf("statuses %v", statuses)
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
