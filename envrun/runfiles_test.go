package envrun_test

import (
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/rattlery/core/envrun"
)

type rattleRun struct {
	rig                       *bench
	rattle, external, runfile string
}

// newRattleRun lays out what Bazel makes of a rattle_test with a local_path_override.
func newRattleRun(t *testing.T) rattleRun {
	t.Helper()

	rig := newBench(t)
	root := t.TempDir()
	rattle := filepath.Join(root, "workspaces", "id", "rattle")
	project := filepath.Join(root, "project")
	base := filepath.Join(root, "base")
	execroot := filepath.Join(base, "execroot", "_main")
	runfiles := filepath.Join(execroot, "bazel-out", "bin", "t.runfiles")
	external := filepath.Join(base, "external", "rattle+")

	put(t, filepath.Join(rattle, "bazel", "run_tests.sh"), "from rattle")
	put(t, filepath.Join(base, "DO_NOT_BUILD_HERE"), project)
	put(t, filepath.Join(runfiles, "_main", "pkg", "one.sh"), "one")

	for _, dir := range []string{
		filepath.Join(project, ".rtly"), filepath.Dir(external), filepath.Join(execroot, "external"),
		filepath.Join(runfiles, "rattle+", "bazel"),
	} {
		err := os.MkdirAll(dir, 0o750)
		if err != nil {
			t.Fatal(err)
		}
	}

	link(t, rattle, filepath.Join(project, ".rtly", "rattle"))
	link(t, filepath.Join(project, ".rtly", "rattle"), external)
	link(t, external, filepath.Join(execroot, "external", "rattle+"))

	runfile := filepath.Join(runfiles, "rattle+", "bazel", "run_tests.sh")
	link(t, filepath.Join(execroot, "external", "rattle+", "bazel", "run_tests.sh"), runfile)

	rig.config.Tests[0].Runfiles = runfiles
	rig.config.Toolchain = rattle

	return rattleRun{rig: rig, rattle: rattle, external: external, runfile: runfile}
}

func copied(rig *bench) map[string]string {
	files := map[string]string{}

	for _, one := range rig.calls() {
		maps.Copy(files, one.Files)
	}

	return files
}

func TestRunCopiesRattleTestRunfiles(t *testing.T) {
	t.Parallel()

	run := newRattleRun(t)
	run.rig.run("")

	files := copied(run.rig)
	if got := files["rtly/tests/0/rattle+/bazel/run_tests.sh"]; got != "from rattle" {
		t.Errorf("got %q of %v", got, files)
	}
}

func TestRunRefusesRattleNobodyNamed(t *testing.T) {
	t.Parallel()

	run := newRattleRun(t)
	run.rig.config.Toolchain = ""
	run.rig.run(envrun.ReasonUnsupported)
}

func TestRunRefusesLinksPastTheRattleRoots(t *testing.T) {
	t.Parallel()

	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}

	secret := filepath.Join(t.TempDir(), "id")
	put(t, secret, "secret")

	targets := map[string]string{"home": home, "key": secret, "etc": "/etc"}

	for name, target := range targets {
		for _, place := range []func(rattleRun) string{
			func(run rattleRun) string { return filepath.Join(run.rig.dir, "runfiles", "_main", "out") },
			func(run rattleRun) string { return filepath.Join(run.rattle, "out") },
			func(run rattleRun) string { return filepath.Join(filepath.Dir(run.external), "other") },
		} {
			_, err := os.Stat(target)
			if err != nil {
				continue
			}

			run := newRattleRun(t)
			from := place(run)
			link(t, target, from)
			link(t, from, filepath.Join(filepath.Dir(run.runfile), "leak"))
			run.rig.run(envrun.ReasonUnsupported)

			for path, body := range copied(run.rig) {
				if body == "secret" {
					t.Errorf("%s: %s was copied", name, path)
				}
			}
		}
	}
}

func TestRunRefusesAnOverrideThatLeadsElsewhere(t *testing.T) {
	t.Parallel()

	run := newRattleRun(t)
	elsewhere := t.TempDir()
	put(t, filepath.Join(elsewhere, "bazel", "run_tests.sh"), "secret")

	err := os.Remove(run.external)
	if err != nil {
		t.Fatal(err)
	}

	link(t, elsewhere, run.external)
	run.rig.run(envrun.ReasonUnsupported)
}
