package recheck_test

import (
	"slices"
	"strings"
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

func TestEnvIsExact(t *testing.T) {
	t.Parallel()

	want := []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/h", "LANG=C"}

	got := recheck.Env("/h")
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestParseReportRefusesOversize(t *testing.T) {
	t.Parallel()

	raw := []byte(`{"declarations":[],"x":"` + strings.Repeat("a", recheck.MaxReport) + `"}`)

	_, err := recheck.ParseReport(raw)
	if err == nil {
		t.Fatal("accepted a report over MaxReport")
	}
}
