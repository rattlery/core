//go:build linux && arm64

package archive

import (
	"syscall"
	"testing"
)

func TestRenameatNumberARM64(t *testing.T) {
	t.Parallel()

	if renameatARM64 != syscall.SYS_RENAMEAT2 {
		t.Errorf("renameat2 is %d", syscall.SYS_RENAMEAT2)
	}
}
