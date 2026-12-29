package envrun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os/exec"
	"slices"
	"strings"
	"time"
)

const (
	exitNotRunnable = 126
	exitNotFound    = 127
	tailBytes       = 4096
	waitDelay       = 10 * time.Second
)

type engine struct {
	out    io.Writer
	prefix []string
}

// tail keeps the end of an output, and passes all of it on.
type tail struct {
	to   io.Writer
	data []byte
}

func (t *tail) Write(part []byte) (int, error) {
	t.data = append(t.data, part...)
	if over := len(t.data) - tailBytes; over > 0 {
		t.data = t.data[over:]
	}

	if t.to != nil {
		_, _ = t.to.Write(part) //nolint:errcheck // a reader that is gone does not stop the run
	}

	return len(part), nil
}

func (e engine) command(ctx context.Context, args []string) *exec.Cmd {
	argv := slices.Concat(e.prefix, args)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // the caller's engine
	cmd.WaitDelay = waitDelay

	return cmd
}

func report(err error, said []byte) error {
	if err == nil {
		return nil
	}

	return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(said)))
}

// run passes the output on to the caller.
func (e engine) run(ctx context.Context, args ...string) error {
	return e.feed(ctx, nil, args...)
}

func (e engine) feed(ctx context.Context, input io.Reader, args ...string) error {
	said := &tail{to: e.out, data: nil}
	cmd := e.command(ctx, args)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = input, said, said

	return report(cmd.Run(), said.data)
}

// output gives what the engine answers, and keeps it from the caller.
func (e engine) output(ctx context.Context, args ...string) (string, error) {
	var out bytes.Buffer

	said := &tail{to: nil, data: nil}
	cmd := e.command(ctx, args)
	cmd.Stdout, cmd.Stderr = &out, said

	err := report(cmd.Run(), said.data)

	return out.String(), err
}

func exitCode(err error) int {
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		return exit.ExitCode()
	}

	return -1
}

func sortedKeys(env map[string]string) []string {
	return slices.Sorted(maps.Keys(env))
}
