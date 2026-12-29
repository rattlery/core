package envrun_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rattlery/core/envrun"
)

const (
	childConfig = "ENVRUN_TEST_CONFIG"
	pollEvery   = 50 * time.Millisecond
	// hang outlasts any run of a test, and patience is reached only when something is broken.
	hang     = time.Hour
	patience = 5 * time.Minute
)

func watchEnd(rig *bench) bool {
	return slices.ContainsFunc(rig.noted(watchFile), func(made call) bool {
		return made.Args[0] == watchEnded
	})
}

func until(t *testing.T, what string, done func() bool) {
	t.Helper()

	for start := time.Now(); !done(); time.Sleep(pollEvery) {
		if time.Since(start) > patience {
			t.Fatal("never saw " + what)
		}
	}
}

const dockerVersion = "Docker version 26.1.5"

func TestRunKilledEndsContainer(t *testing.T) {
	if raw := os.Getenv(childConfig); raw != "" {
		var cfg envrun.Config

		err := json.Unmarshal([]byte(raw), &cfg) //nolint:musttag // read back by this test
		if err != nil {
			t.Fatal(err)
		}

		envrun.Run(context.Background(), cfg)

		return
	}

	t.Parallel()

	rig := newBench(t, answer{Match: setupMatch, Say: "", Code: 0, Wait: hang})
	cfg := rig.config
	cfg.Out = nil

	raw, err := json.Marshal(cfg) //nolint:musttag // read back by this test
	if err != nil {
		t.Fatal(err)
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	child := exec.CommandContext( //nolint:gosec // itself
		context.Background(), self, "-test.run=^TestRunKilledEndsContainer$")

	child.Env = append(os.Environ(), childConfig+"="+string(raw))

	err = child.Start()
	if err != nil {
		t.Fatal(err)
	}

	until(t, "the setup", func() bool { return slices.Contains(rig.verbs(), "setup") })

	if watchEnd(rig) {
		t.Fatal("the watch ended while the run lived")
	}

	_ = child.Process.Kill() //nolint:errcheck // it is meant to die
	_ = child.Wait()         //nolint:errcheck // it was killed

	until(t, "the end of the watch", func() bool { return watchEnd(rig) })

	script := rig.noted(watchFile)[0].Args
	if !strings.Contains(script[len(script)-1], "kill -KILL -1") {
		t.Errorf("watch was %q", script)
	}

	// The engine left waiting runs this test binary, so it ends before the test does.
	put(t, filepath.Join(rig.dir, freeFile), "")
	until(t, "the engine to end", func() bool { return len(rig.noted(freedFile)) > 0 })
}

func TestRunRemovesWhatDeadRunsLeft(t *testing.T) {
	t.Parallel()

	first := newBench(t)
	first.run("")

	own := first.calls()[runAt].Args[3]
	parts := strings.Split(own, "-")

	gone := exec.CommandContext( //nolint:gosec // itself
		context.Background(), os.Args[0], "-test.run=^$")

	err := gone.Run()
	if err != nil {
		t.Fatal(err)
	}

	parts[3] = strconv.Itoa(gone.Process.Pid)
	left := strings.Join(parts, "-")
	foreign := strings.Replace(left, parts[2], "00000000", 1)
	listed := left + "\n" + own + "\n" + foreign + "\nrtly-env-other\n"

	rig := newBench(t,
		answer{Match: "ps --all", Say: listed, Code: 0, Wait: 0},
		answer{Match: "network ls", Say: listed, Code: 0, Wait: 0})
	rig.run("")

	var removed []string

	for _, made := range rig.calls() {
		if joined := strings.Join(made.Args, " "); strings.HasSuffix(joined, left) {
			removed = append(removed, joined)
		}
	}

	if want := []string{"rm -f -v " + left, "network rm " + left}; !slices.Equal(removed, want) {
		t.Errorf("removed %q, want %q", removed, want)
	}

	if slices.ContainsFunc(rig.calls(), func(made call) bool {
		last := made.Args[len(made.Args)-1]

		return made.Args[0] == "rm" && (last == own || last == foreign)
	}) {
		t.Error("removed a run that may live")
	}
}

func TestRunCleansOutput(t *testing.T) {
	t.Parallel()

	esc := string(rune(27))
	evil := "::stop-commands::x\r::add-mask::a\n" + esc + "[2J" + esc + "]52;c;aGk=" + string(
		rune(7),
	) +
		string(
			rune(0x9b),
		) + "x ##[error]y\n" + strings.Repeat(
		"z",
		9000,
	) + "::end"
	rig := newBench(t, answer{Match: setupMatch, Say: evil, Code: 1, Wait: 0})

	var out bytes.Buffer

	rig.config.Out = &out
	got := rig.run(envrun.ReasonSetupFailed)

	for name, text := range map[string]string{"out": out.String(), "detail": got.Detail} {
		if strings.ContainsAny(text, string([]rune{7, 13, 27, 0x9b})) ||
			strings.Contains(text, "##[") {
			t.Errorf("%s = %q", name, text)
		}

		for place, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
			if !strings.HasPrefix(line, "| ") && (name == "out" || place > 0) {
				t.Errorf("%s has the line %.60q", name, line)
			}
		}
	}

	if !strings.Contains(out.String(), "| ::add-mask::a\n") {
		t.Errorf("out = %.200q", out.String())
	}
}

func TestRunPackageCannotClaimAFullDisk(t *testing.T) {
	t.Parallel()

	said := "echo: no space left on device"
	newBench(
		t,
		answer{Match: setupMatch, Say: said, Code: 1, Wait: 0},
	).run(envrun.ReasonSetupFailed)
	newBench(
		t,
		answer{Match: testsMatch, Say: said, Code: 1, Wait: 0},
	).run(envrun.ReasonTestsFailed)
}

func TestRunPullFailureThatMayPassIsOurFault(t *testing.T) {
	t.Parallel()

	for say, reason := range map[string]envrun.Reason{
		"toomanyrequests: You have reached your pull rate limit": envrun.ReasonOurFault,
		"dial tcp: i/o timeout":                                  envrun.ReasonOurFault,
		"manifest unknown":                                       envrun.ReasonImageUnavailable,
		"requested access to the resource is denied":             envrun.ReasonImageUnavailable,
		"unauthorized: authentication required":                  envrun.ReasonImageUnavailable,
	} {
		newBench(t, answer{Match: pullVerb, Say: say, Code: 125, Wait: 0}).run(reason)
	}
}

func TestRunSkipsDanglingLink(t *testing.T) {
	t.Parallel()

	rig := newBench(t)
	link(t, "nowhere", filepath.Join(rig.dir, "runfiles", "_main", "gone"))
	rig.run("")
}

func TestRunSendsLinkedContentOnce(t *testing.T) {
	t.Parallel()

	const levels = 10

	rig := newBench(t)
	main := filepath.Join(rig.dir, "runfiles", "_main")
	level := func(n int) string { return filepath.Join(main, "d"+strconv.Itoa(n)) }

	put(t, filepath.Join(level(levels), "blob"), "x")

	for depth := range levels {
		err := os.MkdirAll(level(depth), 0o750)
		if err != nil {
			t.Fatal(err)
		}

		link(t, level(depth+1), filepath.Join(level(depth), "a"))
		link(t, level(depth+1), filepath.Join(level(depth), "b"))
	}

	rig.run("")

	entries, copies := 0, 0

	for _, made := range rig.calls() {
		for name, body := range made.Files {
			entries++

			if body == "x" && strings.HasSuffix(name, "blob") {
				copies++
			}
		}
	}

	if copies != 1 || entries > 5*levels {
		t.Errorf("%d copies in %d entries", copies, entries)
	}
}

func TestRunRefusesNoPackageFolder(t *testing.T) {
	t.Parallel()

	rig := newBench(t)
	rig.config.PackageDir = ""
	rig.run(envrun.ReasonOurFault)

	if calls := rig.calls(); len(calls) != 0 {
		t.Errorf("got %v", calls)
	}
}

func TestRunRunsNoTestWhereNetworkStays(t *testing.T) {
	t.Parallel()

	for _, fault := range []answer{
		{Match: networksLeft, Say: "1", Code: 0, Wait: 0},
		{Match: networksLeft, Say: "", Code: 1, Wait: 0},
		{Match: routes, Say: "", Code: 1, Wait: 0},
	} {
		rig := newBench(t, fault)
		got := rig.run(envrun.ReasonOurFault)

		if slices.Contains(rig.verbs(), "test") || slices.Contains(rig.verbs(), "cp tests") ||
			len(got.Tests) != 0 {
			t.Errorf("%q: got %v", fault.Match, rig.verbs())
		}
	}
}

func TestRunDockerEmptiesProxies(t *testing.T) {
	t.Parallel()

	rig := newBench(t, answer{Match: versionMatch, Say: dockerVersion, Code: 0, Wait: 0})
	rig.config.File.Env = map[string]string{"NO_PROXY": "db"}
	rig.run("")

	run := " " + strings.Join(rig.calls()[runAt].Args, " ") + " "

	for _, want := range []string{" HTTP_PROXY= ", " https_proxy= ", " ALL_PROXY= ", " NO_PROXY=db "} {
		if !strings.Contains(run, want) {
			t.Errorf("run lacks %q: %q", want, run)
		}
	}

	if strings.Contains(run, " NO_PROXY= ") {
		t.Errorf("the package's own value is lost: %q", run)
	}
}
