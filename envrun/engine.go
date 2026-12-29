package envrun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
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
	// env is added to the client's own environment.
	env []string
}

// tail keeps the end of an output, and passes all of it on.
type tail struct {
	to   io.Writer
	data []byte
	cut  bool
}

func (t *tail) Write(part []byte) (int, error) {
	t.data = append(t.data, part...)
	if over := len(t.data) - tailBytes; over > 0 {
		t.data = t.data[over:]
		t.cut = true
	}

	if t.to != nil {
		_, _ = t.to.Write(part) //nolint:errcheck // a reader that is gone does not stop the run
	}

	return len(part), nil
}

// text starts at a whole line, or marks the rest of one.
func (t *tail) text() string {
	text := string(t.data)
	if !t.cut {
		return text
	}

	if _, rest, found := strings.Cut(text, "\n"); found && rest != "" {
		return rest
	}

	return mark + strings.ToValidUTF8(text, "")
}

func (e engine) command(ctx context.Context, args []string) *exec.Cmd {
	argv := slices.Concat(e.prefix, args)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // the caller's engine
	cmd.WaitDelay = waitDelay

	if len(e.env) > 0 {
		cmd.Env = append(os.Environ(), e.env...)
	}

	return cmd
}

func report(err error, said string) error {
	if err == nil {
		return nil
	}

	return fmt.Errorf("%w: %s", err, strings.TrimSpace(said))
}

// run passes the output on to the caller.
func (e engine) run(ctx context.Context, args ...string) error {
	return e.feed(ctx, nil, args...)
}

func (e engine) feed(ctx context.Context, input io.Reader, args ...string) error {
	said := &tail{to: e.out, data: nil, cut: false}
	clean := newCleaner(said)
	cmd := e.command(ctx, args)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = input, clean, clean

	err := cmd.Run()

	clean.end()

	return report(err, said.text())
}

// output gives what the engine answers, and keeps it from the caller.
func (e engine) output(ctx context.Context, args ...string) (string, error) {
	var out bytes.Buffer

	said := &tail{to: nil, data: nil, cut: false}
	clean := newCleaner(said)
	cmd := e.command(ctx, args)
	cmd.Stdout, cmd.Stderr = &out, clean

	err := cmd.Run()

	clean.end()

	err = report(err, said.text())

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
