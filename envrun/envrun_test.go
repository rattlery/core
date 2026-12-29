package envrun_test

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rattlery/core/envrun"
)

// The places of these calls in a passed run.
const (
	runAt   = 6
	testsAt = 14
	testAt  = 15
)

func TestRunCutsNetworkAfterSetupBeforeTests(t *testing.T) {
	t.Parallel()

	rig := newBench(t)
	got := rig.run("")

	order := []string{
		versionMatch, "ps", "network ls", pullVerb, "image", netVerb, "run", "cp package", "setup",
		"inspect", "shell", cutVerb, "inspect", "routes", "cp tests", "test", "rm", "network rm",
	}
	if !slices.Equal(rig.verbs(), order) {
		t.Errorf("got %v", rig.verbs())
	}

	if got.Digest != "sha256:abc" || got.Image != "docker.io/library/alpine:latest" ||
		!slices.Equal(got.Tests, []envrun.Outcome{{Label: "//pkg:one", Passed: true}}) {
		t.Errorf("got %#v", got)
	}

	calls := rig.calls()
	run := strings.Join(calls[runAt].Args, " ")

	if !strings.Contains(run, " --env A=1 --env B=2 --entrypoint /bin/sh ") ||
		strings.Contains(run, "--privileged") || strings.Contains(run, "--volume") {
		t.Errorf("run was %q", run)
	}

	if calls[testsAt].Files["rtly/tests/0/_main/pkg/one.sh"] != "one" {
		t.Errorf("tests copied %v", calls[testsAt].Files)
	}

	test := calls[testAt].Args
	if !slices.Equal(test[len(test)-2:], []string{"/rtly/tests/0", "pkg/one.sh"}) {
		t.Errorf("test was %q", test)
	}
}

func TestRunSetupFailure(t *testing.T) {
	t.Parallel()

	rig := newBench(t, answer{Match: setupMatch, Say: "boom", Code: 2, Wait: 0})
	rig.run(envrun.ReasonSetupFailed)

	if slices.Contains(rig.verbs(), "test") || slices.Contains(rig.verbs(), "cp tests") {
		t.Errorf("got %v", rig.verbs())
	}
}

func TestRunImageTooBig(t *testing.T) {
	t.Parallel()

	rig := newBench(t)
	rig.config.MaxImage = 99
	rig.run(envrun.ReasonImageTooBig)

	if slices.Contains(rig.verbs(), "run") {
		t.Errorf("got %v", rig.verbs())
	}

	exact := newBench(t)
	exact.config.MaxImage = 100
	exact.run("")
}

func timeout(args []string) (int, bool) {
	place := slices.Index(args, "--timeout")
	if place < 0 {
		return 0, false
	}

	seconds, err := strconv.Atoi(args[place+1])

	return seconds, err == nil
}

func TestRunPodmanTimeoutFlag(t *testing.T) {
	t.Parallel()

	limited := newBench(t)
	limited.config.Limit = time.Hour
	limited.run("")

	seconds, ok := timeout(limited.calls()[runAt].Args)
	if !ok || seconds > 3600 || seconds < 3000 {
		t.Errorf("run was %q", limited.calls()[runAt].Args)
	}

	free := newBench(t)
	free.run("")

	if _, ok := timeout(free.calls()[runAt].Args); ok {
		t.Errorf("run without a limit was %q", free.calls()[runAt].Args)
	}

	docker := newBench(
		t,
		answer{Match: versionMatch, Say: "Docker version 26.1.5", Code: 0, Wait: 0},
	)
	docker.config.Limit = time.Hour
	docker.run("")

	if args := docker.calls()[runAt].Args; slices.Contains(args, "--timeout") ||
		slices.Contains(args, "--http-proxy=false") {
		t.Errorf("docker run was %q", args)
	}
}

func TestRunStopsAtTheLimit(t *testing.T) {
	t.Parallel()

	// A busy machine can use up a short limit before the setup, so the limit grows until it does not.
	for limit := 2 * time.Second; limit < patience; limit *= 2 {
		slow := newBench(t, answer{Match: setupMatch, Say: "", Code: 0, Wait: hang})
		slow.config.Limit = limit
		slow.run(envrun.ReasonTooLong)

		verbs := slow.verbs()
		if !slices.Contains(verbs, "setup") {
			continue
		}

		if !slices.Contains(verbs, "rm") {
			t.Errorf("got %v", verbs)
		}

		return
	}

	t.Fatal("no limit reached the setup")
}

func TestRunCleansUpAfterFailure(t *testing.T) {
	t.Parallel()

	for _, fault := range []struct {
		match  string
		reason envrun.Reason
		code   int
	}{
		{netVerb, envrun.ReasonOurFault, 1},
		{"run --detach", envrun.ReasonNoShell, 127},
		{"cp -", envrun.ReasonOurFault, 1},
		{"command -v", envrun.ReasonNoShell, 1},
		{cutVerb, envrun.ReasonOurFault, 1},
		{testsMatch, envrun.ReasonTestsFailed, 1},
	} {
		rig := newBench(t, answer{Match: fault.match, Say: "no", Code: fault.code, Wait: 0})
		rig.run(fault.reason)

		verbs := rig.verbs()
		if verbs[len(verbs)-1] != "network rm" {
			t.Errorf("%s: got %v", fault.match, verbs)
		}

		if fault.match != netVerb && verbs[len(verbs)-2] != "rm" {
			t.Errorf("%s: got %v", fault.match, verbs)
		}

		if fault.match == cutVerb && slices.Contains(verbs, "test") {
			t.Errorf("tests ran with a network: %v", verbs)
		}
	}
}

const testsMatch = "/rtly/tests/0 pkg/one.sh"

func TestRunReasons(t *testing.T) {
	t.Parallel()

	for _, fault := range []struct {
		reason envrun.Reason
		answer answer
	}{
		{envrun.ReasonImageUnavailable, answer{Match: pullVerb, Say: "denied", Code: 125, Wait: 0}},
		{envrun.ReasonNotAMD64, answer{
			Match: pullVerb, Say: "no matching manifest for linux/amd64", Code: 1, Wait: 0,
		}},
		{envrun.ReasonNotAMD64, answer{Match: "image inspect", Say: "arm64\n1\n", Code: 0, Wait: 0}},
		{envrun.ReasonDiskFull, answer{
			Match: pullVerb, Say: "No space left on device", Code: 1, Wait: 0,
		}},
		{envrun.ReasonSetupFailed, answer{Match: "{{.State.Running}}", Say: "false", Code: 0, Wait: 0}},
	} {
		rig := newBench(t, fault.answer)
		rig.run(fault.reason)
	}

	none := newBench(t)
	none.config.Tests = nil
	none.run(envrun.ReasonNoBuild)

	if calls := none.calls(); len(calls) != 0 {
		t.Errorf("got %v", calls)
	}
}

func link(t *testing.T, to, name string) {
	t.Helper()

	err := os.Symlink(to, name)
	if err != nil {
		t.Skip("this host makes no symbolic links: ", err)
	}
}

func TestRunRefusesLinkOutOfTree(t *testing.T) {
	t.Parallel()

	secret := filepath.Join(t.TempDir(), "id")
	put(t, secret, "secret")

	for name, place := range map[string]func(*bench) string{
		"package":  func(rig *bench) string { return filepath.Join(rig.dir, "package", "key") },
		"runfiles": func(rig *bench) string { return filepath.Join(rig.dir, "runfiles", "_main", "key") },
		"folder": func(rig *bench) string {
			return filepath.Join(rig.dir, "runfiles", "_main", "pkg", "home")
		},
	} {
		rig := newBench(t)

		target := secret
		if name == "folder" {
			target = filepath.Dir(secret)
		}

		link(t, target, place(rig))

		rig.run(envrun.ReasonUnsupported)

		for _, one := range rig.calls() {
			for path, body := range one.Files {
				if body == "secret" {
					t.Errorf("%s: %s was copied", name, path)
				}
			}
		}

		if slices.Contains(rig.verbs(), "test") {
			t.Errorf("%s: got %v", name, rig.verbs())
		}
	}
}

func TestRunFollowsLinksIntoBazelOutput(t *testing.T) {
	t.Parallel()

	rig := newBench(t)
	root := t.TempDir()
	base := filepath.Join(root, "base")
	workspace := filepath.Join(root, "work")
	runfiles := filepath.Join(base, "execroot", "_main", "bin", "one.runfiles")

	put(t, filepath.Join(base, "DO_NOT_BUILD_HERE"), workspace)
	put(t, filepath.Join(workspace, "data"), "from the workspace")
	put(t, filepath.Join(base, "external", "rules", "run.sh"), "from a module")
	put(t, filepath.Join(runfiles, "_main", "pkg", "one.sh"), "one")
	link(t, filepath.Join(workspace, "data"), filepath.Join(runfiles, "_main", "data"))
	link(t, filepath.Join(base, "external", "rules"), filepath.Join(runfiles, "rules"))

	rig.config.Tests[0].Runfiles = runfiles
	rig.run("")

	files := map[string]string{}

	for _, one := range rig.calls() {
		maps.Copy(files, one.Files)
	}

	if files["rtly/tests/0/_main/data"] != "from the workspace" ||
		files["rtly/tests/0/rules/run.sh"] != "from a module" {
		t.Errorf("got %v", files)
	}
}
