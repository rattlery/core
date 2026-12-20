//go:build linux

package accept

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func alive(pid int) bool {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}

	_, rest, _ := strings.Cut(string(raw), ") ")

	return !strings.HasPrefix(rest, "Z")
}

func childPid(tb testing.TB, mode string) int {
	tb.Helper()

	file := filepath.Join(tb.TempDir(), "pid")
	started := time.Now()

	result, err := viaHelper(tb, mode+":"+file)
	if err != nil || result.String() != acceptedLine || time.Since(started) > 2*time.Second {
		tb.Fatalf("got %v, %v after %v", result, err, time.Since(started))
	}

	raw, err := os.ReadFile(file) //nolint:gosec // a path the test made
	if err != nil {
		tb.Fatal(err)
	}

	pid, err := strconv.Atoi(string(raw))
	if err != nil {
		tb.Fatal(err)
	}

	return pid
}

func TestGroupEndsOnExit(t *testing.T) {
	t.Parallel()

	pid := childPid(t, "grandchild")

	for range 50 {
		if !alive(pid) {
			return
		}

		time.Sleep(50 * time.Millisecond)
	}

	t.Error("the grandchild outlived the checker")
}

func TestEscapedChildDoesNotHold(t *testing.T) {
	t.Parallel()

	pid := childPid(t, "escape")

	err := syscall.Kill(pid, syscall.SIGKILL)
	if err != nil {
		t.Error(err)
	}
}
