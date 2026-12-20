package accept_test

import (
	"context"
	"errors"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/rattlery/core/accept"
)

//nolint:gochecknoglobals // set once by TestMain
var helperPath string

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	dir, err := os.MkdirTemp("", "accept-helper")
	if err != nil {
		return 1
	}

	helperPath = filepath.Join(dir, "helper.exe")

	args := []string{"build", "-o", helperPath, "./testdata/helper"}
	build := exec.CommandContext( //nolint:gosec // a fixed command
		context.Background(),
		"go",
		args...)

	out, err := build.CombinedOutput()
	if err != nil {
		log.Printf("%s", out)

		return 1
	}

	code := m.Run()

	err = os.RemoveAll(dir)
	if err != nil && code == 0 {
		return 1
	}

	return code
}

type failing struct{ err error }

func (f failing) Check(
	context.Context,
	[]byte,
	accept.Facts,
	accept.Policy,
) (accept.Result, error) {
	return accept.Result{}, f.err
}

func defaults(tb testing.TB) (accept.Facts, accept.Policy) {
	tb.Helper()

	policy, err := accept.ParsePolicy(defaultPolicy)
	if err != nil {
		tb.Fatal(err)
	}

	return accept.Facts{Evidence: accept.EvidenceKey, Rechecked: false, Labels: nil}, policy
}

func TestBothAgree(t *testing.T) {
	t.Parallel()

	facts, policy := defaults(t)

	for data, want := range map[string]string{
		readFile(t, "manifest/valid/minimal.json"): acceptKey,
		"{": notCanonical,
	} {
		got, err := accept.Both(t.Context(), accept.Rattle(helperPath), []byte(data), facts, policy)
		if err != nil || got.String() != want {
			t.Errorf("got %v, %v, want %s", got, err, want)
		}
	}
}

func TestBothDisagree(t *testing.T) {
	t.Parallel()

	facts, policy := defaults(t)

	got, err := accept.Both(
		t.Context(),
		accept.Rattle(helperPath),
		[]byte("disagree"),
		facts,
		policy,
	)

	var diff *accept.Mismatch

	if !errors.As(err, &diff) || diff.Go != "reject NOT_CANONICAL" ||
		diff.Other != "reject UNSIGNED" {
		t.Errorf("got %v, %v", got, err)
	}

	if got.Accepted || got.Code != "" {
		t.Errorf("a mismatch returned %v", got)
	}

	want := `accept: checkers differ: go "reject NOT_CANONICAL" other "reject UNSIGNED"`
	if err.Error() != want {
		t.Errorf("text %q", err.Error())
	}
}

func TestBothFailures(t *testing.T) {
	t.Parallel()

	facts, policy := defaults(t)

	for _, data := range []string{"flood", "exit3", "garbage"} {
		_, err := accept.Both(t.Context(), accept.Rattle(helperPath), []byte(data), facts, policy)
		if !errors.Is(err, accept.ErrChecker) {
			t.Errorf("%s: got %v", data, err)
		}
	}

	_, err := accept.Both(
		t.Context(),
		accept.Rattle(helperPath+".missing"),
		[]byte("{"),
		facts,
		policy,
	)
	if !errors.Is(err, accept.ErrChecker) {
		t.Errorf("missing binary: got %v", err)
	}

	_, err = accept.Both(t.Context(), failing{err: os.ErrClosed}, []byte("{"), facts, policy)
	if !errors.Is(err, accept.ErrChecker) {
		t.Errorf("plain error: got %v", err)
	}
}

func TestBothContextEnds(t *testing.T) {
	t.Parallel()

	facts, policy := defaults(t)
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)

	defer cancel()

	_, err := accept.Both(ctx, accept.Rattle(helperPath), []byte("hang"), facts, policy)
	if !errors.Is(err, accept.ErrChecker) {
		t.Errorf("got %v", err)
	}
}

func TestBothTimeCap(t *testing.T) {
	t.Parallel()

	facts, policy := defaults(t)
	start := time.Now()

	_, err := accept.Both(t.Context(), accept.Rattle(helperPath), []byte("hang"), facts, policy)
	if !errors.Is(err, accept.ErrChecker) {
		t.Errorf("got %v", err)
	}

	if took := time.Since(start); took < 9*time.Second || took > 14*time.Second {
		t.Errorf("stopped after %v", took)
	}
}

func TestBothInvalidFacts(t *testing.T) {
	t.Parallel()

	_, policy := defaults(t)
	facts := accept.Facts{Evidence: "other", Rechecked: false, Labels: nil}

	_, err := accept.Both(t.Context(), failing{err: nil}, []byte("{"), facts, policy)
	if err == nil || errors.Is(err, accept.ErrChecker) {
		t.Errorf("got %v", err)
	}
}
