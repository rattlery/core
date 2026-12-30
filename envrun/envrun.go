// Package envrun runs the tests of a package in the container its environment file names.
package envrun

import (
	"context"
	"io"
	"time"

	"github.com/rattlery/core/envfile"
)

type Status string

const (
	StatusQueued      Status = "queued"
	StatusRunning     Status = "running"
	StatusPassed      Status = "passed"
	StatusUnevaluated Status = "unevaluated"
)

type Reason = envfile.Reason

const (
	ReasonNoFile           Reason = "no_file"
	ReasonUnreadable       Reason = envfile.ReasonUnreadable
	ReasonUnsupported      Reason = envfile.ReasonUnsupported
	ReasonImageUnavailable Reason = envfile.ReasonImageUnavailable
	ReasonNotAMD64         Reason = "not_amd64"
	ReasonImageTooBig      Reason = "image_too_big"
	ReasonTooLong          Reason = "too_long"
	ReasonSetupFailed      Reason = "setup_failed"
	ReasonNoShell          Reason = "no_shell"
	ReasonDiskFull         Reason = "disk_full"
	ReasonTestsFailed      Reason = "tests_failed"
	ReasonNoBuild          Reason = "no_build"
	ReasonOurFault         Reason = "our_fault"
)

type Test struct {
	Label string
	// Runfiles is the host path of <exe>.runfiles.
	Runfiles string
	// Exe is the executable's path from Runfiles/_main, with forward slashes, such as pkg/name.
	Exe string
}

type Config struct {
	Out io.Writer
	// Proxy is what the setup commands alone get, such as HTTPS_PROXY. Nil passes nothing.
	Proxy map[string]string
	// PackageDir holds the files of the package's archive and nothing else.
	PackageDir string
	// Toolchain is the pinned Rattle the tests were built with, which runfiles link into.
	// Empty allows none.
	Toolchain string
	// Engine is the argv prefix of docker or podman.
	Engine []string
	Tests  []Test
	File   envfile.File
	// Limit and MaxImage are off at 0.
	Limit    time.Duration
	MaxImage int64
}

type Outcome struct {
	Label  string
	Passed bool
}

type Result struct {
	Status        Status
	Reason        Reason
	Detail        string
	Image, Digest string
	Tests         []Outcome
	Took          time.Duration
}

// Run reads PackageDir and the runfiles in this process and hands them to the engine on stdin.
//
//nolint:gocritic // Config is passed by value: the signature is a fixed contract.
func Run(ctx context.Context, cfg Config) Result {
	start := time.Now()

	if cfg.Limit > 0 {
		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeoutCause(ctx, cfg.Limit, errLimit)
		defer cancel()
	}

	run := &runner{
		cfg: cfg, engine: engine{prefix: cfg.Engine, out: cfg.Out, env: nil}, start: start,
		name: "", image: "", digest: "", outcomes: nil, podman: false,
		unbuilt: map[int]bool{},
	}
	stopped := run.run(ctx)

	status := StatusPassed
	if stopped.reason != "" {
		status = StatusUnevaluated
	}

	return Result{
		Status: status, Reason: stopped.reason, Detail: tidy(stopped.detail), Image: cfg.File.Image,
		Digest: run.digest, Tests: run.outcomes, Took: time.Since(start),
	}
}
