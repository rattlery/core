package envrun

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	workDir     = "/workspaces/package"
	testsDir    = "/rtly/tests"
	platform    = "linux/amd64"
	amd64       = "amd64"
	cleanupTime = time.Minute
	nameLength  = 12
	inspectArgs = 3
)

const (
	shellCheck = `for t in bash od sed timeout mktemp realpath; do ` +
		`command -v "$t" >/dev/null || exit 1; done`
	testScript = `cd "$1/_main" && export TEST_SRCDIR="$1" TEST_WORKSPACE=_main && ` +
		`t=$(mktemp -d) && export TEST_TMPDIR="$t" TMPDIR="$t" && exec "./$2"`
	// It succeeds only where no route leads anywhere but to the container itself.
	routeCheck = `[ -e /proc/net/route ] || exit 1; ` +
		`while read -r dev _; do [ "$dev" = Iface ] || [ "$dev" = lo ] || exit 1; done ` +
		`</proc/net/route; [ ! -e /proc/net/ipv6_route ] || ` +
		`while read -r _ _ _ _ _ _ _ _ _ dev; do [ "$dev" = lo ] || exit 1; done </proc/net/ipv6_route`
	// idle is what the devcontainer standard runs where it overrides the image's command.
	idle = `trap 'exit 0' TERM; while sleep 1 & wait $!; do :; done`
)

var errLimit = errors.New("over the time limit")

// failure says why a run stopped. An empty reason is a pass.
type failure struct {
	reason Reason
	detail string
}

func passed() failure { return failure{reason: "", detail: ""} }

func failed(reason Reason, detail string) failure { return failure{reason: reason, detail: detail} }

type runner struct {
	start       time.Time
	name, image string
	digest      string
	engine      engine
	outcomes    []Outcome
	unbuilt     map[int]bool
	cfg         Config
	podman      bool
}

func (r *runner) run(ctx context.Context) failure {
	switch {
	case len(r.cfg.Tests) == 0:
		return failed(ReasonNoBuild, "no test targets")
	case len(r.cfg.Engine) == 0 || r.cfg.File.Image == "":
		return failed(ReasonOurFault, "no engine or no image was given")
	case r.cfg.PackageDir == "":
		return failed(ReasonOurFault, "no package folder was given")
	default:
	}

	for _, test := range r.cfg.Tests {
		if !filepath.IsLocal(filepath.FromSlash(test.Exe)) {
			return failed(ReasonOurFault, "the test "+test.Label+" has no path inside its runfiles")
		}
	}

	version, err := r.engine.output(ctx, "--version")
	if err != nil {
		return why(ctx, ReasonOurFault, "the engine does not answer", err)
	}

	r.podman = strings.Contains(strings.ToLower(version), "podman")
	r.sweep(ctx)

	stopped := r.pull(ctx)
	if stopped.reason != "" {
		return stopped
	}

	return r.inContainer(ctx)
}

// why turns a failed engine call into a reason, where the clock or the disk does not explain it.
func why(ctx context.Context, reason Reason, what string, err error) failure {
	if diskFull(err.Error()) {
		reason = ReasonDiskFull
	}

	return inside(ctx, reason, what, err)
}

// inside is why for what ran in the container, whose output must not choose the reason.
func inside(ctx context.Context, reason Reason, what string, err error) failure {
	detail := what + ": " + err.Error()

	switch {
	case errors.Is(context.Cause(ctx), errLimit):
		return failed(ReasonTooLong, detail)
	case ctx.Err() != nil:
		return failed(ReasonOurFault, "stopped")
	default:
		return failed(reason, detail)
	}
}

func diskFull(output string) bool {
	return strings.Contains(strings.ToLower(output), "no space left on device")
}

// reference drops the tag beside a digest, which Podman refuses.
func reference(image string) string {
	name, digest, pinned := strings.Cut(image, "@")
	if !pinned {
		return image
	}

	slash := strings.LastIndexByte(name, '/')
	if colon := strings.LastIndexByte(name, ':'); colon > slash {
		name = name[:colon]
	}

	return name + "@" + digest
}

func (r *runner) pull(ctx context.Context) failure {
	r.image = reference(r.cfg.File.Image)

	err := r.engine.run(ctx, "pull", "--platform", platform, r.image)
	if err != nil {
		return why(ctx, pullReason(err.Error()), "pull", err)
	}

	got, err := r.engine.output(ctx, "image", "inspect", "--format",
		"{{.Architecture}}\n{{.Size}}\n{{range .RepoDigests}}{{.}} {{end}}", r.image)
	if err != nil {
		return why(ctx, ReasonOurFault, "inspect the image", err)
	}

	lines := strings.SplitN(got+"\n\n", "\n", inspectArgs+1)

	size, err := strconv.ParseInt(strings.TrimSpace(lines[1]), 10, 64)
	if err != nil {
		return failed(ReasonOurFault, "the engine gave no image size")
	}

	r.digest = digestOf(r.image, strings.Fields(lines[2]))

	switch {
	case strings.TrimSpace(lines[0]) != amd64:
		return failed(ReasonNotAMD64, "the image is for "+strings.TrimSpace(lines[0]))
	case r.cfg.MaxImage > 0 && size > r.cfg.MaxImage:
		return failed(ReasonImageTooBig, fmt.Sprintf("the image has %d bytes", size))
	default:
		return passed()
	}
}

func pullReason(said string) Reason {
	text := strings.ToLower(said)
	has := func(sign string) bool { return strings.Contains(text, sign) }

	switch {
	case has("no matching manifest"), has("no image found in"):
		return ReasonNotAMD64
	// A missing credential helper or a closed socket says nothing about the image.
	case has("executable file not found"), has("permission denied"):
		return ReasonOurFault
	case has("not found"), has("manifest unknown"), has("denied"), has("unauthorized"):
		return ReasonImageUnavailable
	// Anything else, such as a rate limit, may work on another try.
	default:
		return ReasonOurFault
	}
}

func digestOf(image string, repoDigests []string) string {
	if _, digest, pinned := strings.Cut(image, "@"); pinned {
		return digest
	}

	// Docker writes docker.io/library/postgres as postgres.
	name := image[:strings.LastIndexByte(image, ':')]
	short := strings.TrimPrefix(strings.TrimPrefix(name, "docker.io/"), "library/")
	found := ""

	for _, entry := range repoDigests {
		repo, digest, ok := strings.Cut(entry, "@")

		switch {
		case !ok:
		case repo == name || repo == short:
			return digest
		case found == "":
			found = digest
		default:
		}
	}

	return found
}

func (r *runner) inContainer(ctx context.Context) failure {
	r.name = ownName()

	clean := context.WithoutCancel(ctx)
	unwatch := func() {}

	defer func() { unwatch() }() //nolint:gocritic // unwatch is set further down

	defer r.remove(clean, "network", "rm", r.name)

	err := r.engine.run(ctx, "network", "create", r.name)
	if err != nil {
		return why(ctx, ReasonOurFault, "create the network", err)
	}

	defer r.remove(clean, "rm", "-f", "-v", r.name)

	stopped := r.startContainer(ctx)
	if stopped.reason != "" {
		return stopped
	}

	unwatch = r.watch(ctx)

	for _, stage := range []func(context.Context) failure{
		r.copyPackage, r.setUp, r.cutNetwork, r.copyTests, r.runTests,
	} {
		stopped = stage(ctx)
		if stopped.reason != "" {
			return stopped
		}
	}

	return passed()
}

// remove cleans up after a run, also one that was stopped.
func (r *runner) remove(ctx context.Context, args ...string) {
	ctx, cancel := context.WithTimeout(ctx, cleanupTime)
	defer cancel()

	_, _ = r.engine.output(ctx, args...) //nolint:errcheck // there may be nothing to remove
}

func (r *runner) runArgs() []string {
	args := []string{"run", "--detach", "--name", r.name, "--network", r.name, "--pull=never"}

	if r.podman {
		// Podman hands the host's proxy variables, passwords included, to containers.
		args = append(args, "--http-proxy=false")

		if r.cfg.Limit > 0 {
			left := max(1, int(math.Ceil((r.cfg.Limit - time.Since(r.start)).Seconds())))
			args = append(args, "--timeout", strconv.Itoa(left))
		}
	}

	if !r.podman {
		args = append(args, r.emptyProxies()...)
	}

	for _, name := range sortedKeys(r.cfg.File.Env) {
		args = append(args, "--env", name+"="+r.cfg.File.Env[name])
	}

	if r.cfg.File.KeepCommand {
		return append(args, r.image)
	}

	return append(args, "--entrypoint", "/bin/sh", r.image, "-c", idle)
}

// emptyProxies overrides what Docker's client adds from its config, passwords included.
func (r *runner) emptyProxies() []string {
	var args []string

	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "NO_PROXY", "ALL_PROXY"} {
		for _, spelled := range []string{name, strings.ToLower(name)} {
			if _, own := r.cfg.File.Env[spelled]; !own {
				args = append(args, "--env", spelled+"=")
			}
		}
	}

	return args
}

func (r *runner) startContainer(ctx context.Context) failure {
	err := r.engine.run(ctx, r.runArgs()...)
	if err == nil {
		return passed()
	}

	switch code := exitCode(err); {
	case r.cfg.File.KeepCommand:
		return why(ctx, ReasonSetupFailed, "start the container", err)
	case code == exitNotRunnable || code == exitNotFound:
		return why(ctx, ReasonNoShell, "start the container", err)
	default:
		return why(ctx, ReasonOurFault, "start the container", err)
	}
}

func (r *runner) setUp(ctx context.Context) failure {
	for _, step := range r.cfg.File.Steps {
		// A value in the argv would show a proxy's login in the process list.
		client := r.engine
		args := []string{"exec", "--workdir", workDir}

		for _, name := range sortedKeys(r.cfg.Proxy) {
			if _, own := r.cfg.File.Env[name]; !own {
				args = append(args, "--env", name)
				client.env = append(client.env, name+"="+r.cfg.Proxy[name])
			}
		}

		args = append(append(args, r.name), step.Argv...)

		err := client.run(ctx, args...)
		if err != nil {
			return inside(ctx, ReasonSetupFailed, strings.TrimSpace(step.Key+" "+step.Name), err)
		}
	}

	running, err := r.engine.output(ctx, "inspect", "--format", "{{.State.Running}}", r.name)
	if err != nil {
		return why(ctx, ReasonOurFault, "inspect the container", err)
	}

	if strings.TrimSpace(running) != "true" {
		return failed(ReasonSetupFailed, "the container stopped during setup")
	}

	err = r.engine.run(ctx, "exec", r.name, "/bin/sh", "-c", shellCheck)
	if err != nil {
		return inside(ctx, ReasonNoShell, "the image lacks bash or a basic tool", err)
	}

	return passed()
}

// cutNetwork takes the network away from outside, so a server in the container stays up.
func (r *runner) cutNetwork(ctx context.Context) failure {
	err := r.engine.run(ctx, "network", "disconnect", r.name, r.name)
	if err != nil {
		return why(ctx, ReasonOurFault, "cut the network", err)
	}

	left, err := r.engine.output(ctx, "inspect", "--format",
		"{{len .NetworkSettings.Networks}}", r.name)
	if err != nil {
		return why(ctx, ReasonOurFault, "check that the network is cut", err)
	}

	if strings.TrimSpace(left) != "0" {
		return failed(ReasonOurFault, "the network is still connected, so no test ran")
	}

	err = r.engine.run(ctx, "exec", r.name, "bash", "-c", routeCheck)
	if err != nil {
		return inside(ctx, ReasonOurFault, "the container still has a route, so no test ran", err)
	}

	return passed()
}

func (r *runner) runTests(ctx context.Context) failure {
	broken := 0

	for place, test := range r.cfg.Tests {
		if r.unbuilt[place] {
			r.outcomes = append(r.outcomes, Outcome{Label: test.Label, Passed: false})
			broken++

			continue
		}

		err := r.engine.run(ctx, "exec", r.name, "bash", "-c", testScript, "bash",
			testsDir+"/"+strconv.Itoa(place), test.Exe)
		if ctx.Err() != nil {
			return why(ctx, ReasonOurFault, test.Label, context.Cause(ctx))
		}

		r.outcomes = append(r.outcomes, Outcome{Label: test.Label, Passed: err == nil})

		if err != nil {
			broken++
		}
	}

	switch {
	case broken > 0:
		return failed(ReasonTestsFailed, fmt.Sprintf("%d of %d tests", broken, len(r.cfg.Tests)))
	default:
		return passed()
	}
}
