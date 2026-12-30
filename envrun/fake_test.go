package envrun_test

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rattlery/core/envfile"
	"github.com/rattlery/core/envrun"
)

// The test binary is the engine too: it answers from a plan and notes every call.
const (
	fakeMark = "fake-engine"
	planFile = "plan.json"
	logFile  = "calls.log"
	// An engine that waits goes on once freeFile exists, and notes that in freedFile.
	freeFile  = "free"
	freedFile = "freed.log"
)

type answer struct {
	// Match is a part of the joined arguments.
	Match string        `json:"match"`
	Say   string        `json:"say"`
	Code  int           `json:"code"`
	Wait  time.Duration `json:"wait"`
}

type call struct {
	Files map[string]string `json:"files"`
	// Taken holds what a bare --env name takes from the client's environment.
	Taken map[string]string `json:"taken"`
	Args  []string          `json:"args"`
}

const (
	versionMatch = "--version"
	setupMatch   = "make ready"
	cutVerb      = "network disconnect"
	netVerb      = "network create"
	pullVerb     = "pull"
	execVerb     = "exec"
	watching     = "--interactive"
	watchFile    = "watch.log"
	watchEnded   = "watch ended"
	networksLeft = "{{len .NetworkSettings.Networks}}"
	routes       = "/proc/net/route"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == fakeMark {
		os.Exit(fake(os.Args[2], os.Args[3:]))
	}

	// A race build otherwise sleeps a second at the end of every engine call.
	err := os.Setenv("GORACE", strings.TrimSpace(os.Getenv("GORACE")+" atexit_sleep_ms=0"))
	if err != nil {
		panic(err)
	}

	m.Run()
}

// linger waits as a slow engine does, until the time is up or the test frees it.
func linger(dir string, wait time.Duration) error {
	for start := time.Now(); time.Since(start) < wait; time.Sleep(pollEvery) {
		_, err := os.Stat(filepath.Join(dir, freeFile)) //nolint:gosec // the test's folder
		if err == nil {
			return note(
				filepath.Join(dir, freedFile),
				call{Files: nil, Taken: nil, Args: []string{freeFile}},
			)
		}
	}

	return nil
}

func fake(dir string, args []string) int {
	var plan []answer

	raw, err := os.ReadFile(filepath.Join(dir, planFile)) //nolint:gosec // the test's folder
	if err != nil || json.Unmarshal(raw, &plan) != nil {
		return 99
	}

	if slices.Contains(args, watching) {
		return watched(dir, args)
	}

	made := call{Files: nil, Taken: taken(args), Args: args}
	if args[0] == "cp" {
		made.Files = unpack(os.Stdin)
	}

	if note(filepath.Join(dir, logFile), made) != nil {
		return 99
	}

	joined := strings.Join(args, " ")

	for _, one := range plan {
		if strings.Contains(joined, one.Match) {
			err = linger(dir, one.Wait)
			if err == nil {
				_, err = os.Stdout.WriteString(one.Say)
			}

			if err != nil {
				return 99
			}

			return one.Code
		}
	}

	return 0
}

// watched notes the watcher, and notes again when its pipe closes.
func watched(dir string, args []string) int {
	name := filepath.Join(dir, watchFile)
	if note(name, call{Files: nil, Taken: nil, Args: args}) != nil {
		return 99
	}

	_, err := io.Copy(io.Discard, os.Stdin)
	if err != nil || note(name, call{Files: nil, Taken: nil, Args: []string{watchEnded}}) != nil {
		return 99
	}

	return 0
}

func taken(args []string) map[string]string {
	out := map[string]string{}

	for place := 1; place < len(args); place++ {
		if name := args[place]; args[place-1] == "--env" && !strings.Contains(name, "=") {
			out[name] = os.Getenv(name)
		}
	}

	return out
}

func note(name string, made call) error {
	line, err := json.Marshal(made)
	if err != nil {
		return fmt.Errorf("note: %w", err)
	}

	flags := os.O_APPEND | os.O_CREATE | os.O_WRONLY

	notes, err := os.OpenFile(name, flags, 0o600) //nolint:gosec // the test's folder
	if err != nil {
		return fmt.Errorf("note: %w", err)
	}

	_, err = notes.Write(append(line, '\n'))

	return errors.Join(err, notes.Close())
}

func unpack(from io.Reader) map[string]string {
	files := map[string]string{}

	for stream := tar.NewReader(from); ; {
		head, err := stream.Next()
		if errors.Is(err, io.EOF) {
			return files
		}

		if err != nil {
			files["broken"] = err.Error()

			return files
		}

		body, err := io.ReadAll(stream)
		if err != nil {
			files["broken"] = err.Error()
		}

		files[head.Name] = string(body)
	}
}

type bench struct {
	t      *testing.T
	dir    string
	config envrun.Config
}

// newBench has a podman that knows a 100 byte image, after the answers given here.
func newBench(t *testing.T, plan ...answer) *bench {
	t.Helper()

	dir := t.TempDir()

	plan = append(plan,
		answer{Match: versionMatch, Say: "podman version 5.4.2", Code: 0, Wait: 0},
		answer{
			Match: "image inspect",
			Say:   "amd64\n100\ndocker.io/library/alpine@sha256:abc ", Code: 0, Wait: 0,
		},
		answer{Match: "{{.State.Running}}", Say: "true\n", Code: 0, Wait: 0},
		answer{Match: networksLeft, Say: "0\n", Code: 0, Wait: 0},
	)

	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}

	put(t, filepath.Join(dir, planFile), string(raw))
	put(t, filepath.Join(dir, "package", "BUILD.bazel"), "build")
	put(t, filepath.Join(dir, "runfiles", "_main", "pkg", "one.sh"), "one")

	file, _, reason := envfile.Parse([]byte(`{"image":"alpine","containerEnv":{"B":"2","A":"1"},
		"postCreateCommand":"make ready"}`))
	if reason != "" {
		t.Fatal(reason)
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	return &bench{t: t, dir: dir, config: envrun.Config{
		Engine: []string{
			self,
			fakeMark,
			dir,
		},
		File:       file,
		PackageDir: filepath.Join(dir, "package"),
		Toolchain:  "",
		Tests: []envrun.Test{{
			Label: "//pkg:one", Runfiles: filepath.Join(dir, "runfiles"), Exe: "pkg/one.sh",
		}},
		Limit:    0,
		MaxImage: 0,
		Out:      io.Discard,
		Proxy:    nil,
	}}
}

func put(t *testing.T, name, content string) {
	t.Helper()

	err := os.MkdirAll(filepath.Dir(name), 0o750)
	if err == nil {
		err = os.WriteFile(name, []byte(content), 0o600)
	}

	if err != nil {
		t.Fatal(err)
	}
}

func (b *bench) calls() []call {
	b.t.Helper()

	return b.noted(logFile)
}

func (b *bench) noted(name string) []call {
	b.t.Helper()

	raw, err := os.ReadFile(filepath.Join(b.dir, name)) //nolint:gosec // the test's own
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		b.t.Fatal(err)
	}

	var out []call

	for line := range strings.Lines(string(raw)) {
		var one call

		// An engine is still writing this one.
		if !strings.HasSuffix(line, "\n") {
			break
		}

		err = json.Unmarshal([]byte(line), &one)
		if err != nil {
			b.t.Fatal(err)
		}

		out = append(out, one)
	}

	return out
}

// verbs names each call by its first word, and tells steps, the shell check and tests apart.
func (b *bench) verbs() []string {
	calls := b.calls()
	out := make([]string, 0, len(calls))

	for _, one := range calls {
		out = append(out, verb(one))
	}

	return out
}

func verb(made call) string {
	switch first := made.Args[0]; {
	case first == "network":
		return "network " + made.Args[1]
	case first == execVerb:
		return execKind(strings.Join(made.Args, " "))
	case first != "cp":
		return first
	case made.Files["workspaces/package/BUILD.bazel"] != "":
		return "cp package"
	default:
		return "cp tests"
	}
}

func execKind(line string) string {
	switch {
	case strings.Contains(line, setupMatch):
		return "setup"
	case strings.Contains(line, "command -v"):
		return "shell"
	case strings.Contains(line, routes):
		return "routes"
	default:
		return "test"
	}
}

// run runs the bench and fails the test unless it ends for this reason.
func (b *bench) run(reason envrun.Reason) envrun.Result {
	b.t.Helper()

	got := envrun.Run(context.Background(), b.config)

	status := envrun.StatusUnevaluated
	if reason == "" {
		status = envrun.StatusPassed
	}

	if got.Status != status || got.Reason != reason {
		b.t.Fatalf("got %s %q: %s", got.Status, got.Reason, got.Detail)
	}

	return got
}
