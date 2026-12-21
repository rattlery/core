package recheck_test

import (
	"slices"
	"testing"

	"github.com/rattlery/core/recheck"
)

func TestCommandArgv(t *testing.T) {
	t.Parallel()

	want := []string{"antt", "report", "pkg", "--no-cache"}

	got := recheck.Command("pkg")
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}
