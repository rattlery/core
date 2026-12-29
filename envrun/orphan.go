package envrun

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	namePrefix = "rtly-env-"
	hostBytes  = 4
	// The shell waits on a pipe this process holds, which closes however the process dies.
	// PID 1 ignores a signal it has no handler for, so all others are killed at the end.
	watchScript = `read -r _; kill -TERM 1; kill -INT 1; sleep 5; kill -QUIT 1; sleep 5; kill -KILL -1`
)

// ownName carries the host and process that own a run, so a later run can tell it was left.
func ownName() string {
	return hostPrefix() + strconv.Itoa(os.Getpid()) + "-" +
		strings.ToLower(rand.Text()[:nameLength])
}

func hostPrefix() string {
	host, _ := os.Hostname() //nolint:errcheck // an unnamed host is one name too
	// Containers and WSL distros can share a host name and an engine but not their process ids.
	space, _ := os.Readlink("/proc/self/ns/pid") //nolint:errcheck // only Linux has it
	sum := sha256.Sum256([]byte(host + space))

	return namePrefix + hex.EncodeToString(sum[:hostBytes]) + "-"
}

func abandoned(name string) bool {
	rest, ours := strings.CutPrefix(name, hostPrefix())
	owner, _, found := strings.Cut(rest, "-")
	pid, err := strconv.Atoi(owner)

	return ours && found && err == nil && pid > 0 && !alive(pid)
}

func alive(pid int) bool {
	process, err := os.FindProcess(pid)
	if err != nil {
		return false
	}

	defer process.Release() //nolint:errcheck // only asked

	// Windows fails FindProcess for a process that is gone and has no signal 0.
	if runtime.GOOS == "windows" {
		return true
	}

	err = process.Signal(syscall.Signal(0))

	return err == nil || errors.Is(err, os.ErrPermission)
}

// sweep removes what runs that were killed left behind.
func (r *runner) sweep(ctx context.Context) {
	for _, kind := range []struct{ list, remove []string }{
		{
			[]string{"ps", "--all", "--filter", "name=" + namePrefix, "--format", "{{.Names}}"},
			[]string{"rm", "-f", "-v"},
		},
		{
			[]string{"network", "ls", "--filter", "name=" + namePrefix, "--format", "{{.Name}}"},
			[]string{"network", "rm"},
		},
	} {
		listed, err := r.engine.output(ctx, kind.list...)
		if err != nil {
			continue
		}

		for name := range strings.FieldsSeq(listed) {
			if abandoned(name) {
				r.remove(ctx, append(kind.remove, name)...)
			}
		}
	}
}

// watch ends the container if this process dies. Call what it gives once the container is gone.
func (r *runner) watch(ctx context.Context) func() {
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	cmd := r.engine.command(ctx, []string{
		"exec", "--interactive", "--user", "0", r.name, "/bin/sh", "-c", watchScript,
	})

	held, err := cmd.StdinPipe()
	if err == nil {
		err = cmd.Start()
	}

	if err != nil {
		cancel()

		return func() {}
	}

	return func() {
		defer cancel()

		late := time.AfterFunc(cleanupTime, cancel)
		defer late.Stop()

		_ = held.Close() //nolint:errcheck // the script has no more to read
		_ = cmd.Wait()   //nolint:errcheck // it ends with the container
	}
}
