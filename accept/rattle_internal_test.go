package accept

import (
	"context"
	"errors"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	defaultLine  = "policy signed any -"
	acceptedLine = "accept signed key"
	notCanonText = "reject NOT_CANONICAL"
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

func (f failing) Check(context.Context, []byte, Facts, Policy) (Result, error) {
	return reject(""), f.err
}

func defaults(tb testing.TB) (Facts, Policy) {
	tb.Helper()

	policy, err := ParsePolicy(defaultLine)
	if err != nil {
		tb.Fatal(err)
	}

	return Facts{Evidence: EvidenceKey, Rechecked: false, Labels: nil}, policy
}

func minimal(tb testing.TB) []byte {
	tb.Helper()

	raw, err := os.ReadFile("../testdata/manifest/valid/minimal.json")
	if err != nil {
		tb.Fatal(err)
	}

	return raw
}

func viaHelper(tb testing.TB, data string) (Result, error) {
	tb.Helper()

	facts, policy := defaults(tb)

	return Rattle(helperPath).Check( //nolint:wrapcheck // the tests read the raw error
		tb.Context(), []byte(data), facts, policy)
}

func TestBothAgree(t *testing.T) {
	t.Parallel()

	facts, policy := defaults(t)

	for data, want := range map[string]string{
		string(minimal(t)): acceptedLine,
		"{":                notCanonText,
	} {
		got, err := Both(t.Context(), Rattle(helperPath), []byte(data), facts, policy)
		if err != nil || got.String() != want {
			t.Errorf("got %v, %v, want %s", got, err, want)
		}
	}
}

func TestBothDisagree(t *testing.T) {
	t.Parallel()

	facts, policy := defaults(t)

	got, err := Both(t.Context(), Rattle(helperPath), []byte("disagree"), facts, policy)

	var diff *Mismatch

	if !errors.As(err, &diff) || diff.Go != notCanonText || diff.Other != "reject UNSIGNED" {
		t.Fatalf("got %v, %v", got, err)
	}

	if got.Accepted || got.Code != "" {
		t.Errorf("a mismatch returned %v", got)
	}

	want := `accept: checkers differ: go "reject NOT_CANONICAL" other "reject UNSIGNED"`
	if err.Error() != want {
		t.Errorf("text %q", err.Error())
	}
}

func TestRattleFailures(t *testing.T) {
	t.Parallel()

	for data, want := range map[string]string{
		"flood":   "output over 256",
		"exit3":   "exit status 3",
		"garbage": "bad result line",
		"nolf":    "not one line",
	} {
		result, err := viaHelper(t, data)
		if !errors.Is(err, ErrChecker) || !strings.Contains(err.Error(), want) || result.Accepted {
			t.Errorf("%s: got %v, %v", data, result, err)
		}
	}
}

func TestRattleEmptyEnvironment(t *testing.T) {
	t.Parallel()

	result, err := viaHelper(t, "env")
	if err != nil || result.String() != acceptedLine {
		t.Errorf("got %v, %v", result, err)
	}
}

func TestRattlePath(t *testing.T) {
	t.Parallel()

	facts, policy := defaults(t)

	for _, binary := range []string{"helper", "./helper", filepath.Base(helperPath), ""} {
		_, err := Both(t.Context(), Rattle(binary), minimal(t), facts, policy)
		if !errors.Is(err, ErrChecker) {
			t.Errorf("%q: got %v", binary, err)
		}
	}

	_, err := Both(t.Context(), Rattle(helperPath+".missing"), []byte("{"), facts, policy)
	if !errors.Is(err, ErrChecker) {
		t.Errorf("missing binary: got %v", err)
	}
}

func TestBothNeverPanics(t *testing.T) {
	t.Parallel()

	facts, policy := defaults(t)

	_, err := Both(t.Context(), nil, []byte("{"), facts, policy)
	if !errors.Is(err, ErrChecker) {
		t.Errorf("nil checker: got %v", err)
	}

	_, err = Both(t.Context(), failing{err: os.ErrClosed}, []byte("{"), facts, policy)
	if !errors.Is(err, ErrChecker) || !errors.Is(err, os.ErrClosed) {
		t.Errorf("plain error: got %v", err)
	}

	_, err = Both(
		t.Context(),
		failing{err: nil},
		[]byte("{"),
		Facts{Evidence: "other", Rechecked: false, Labels: nil},
		policy,
	)
	if err == nil || errors.Is(err, ErrChecker) {
		t.Errorf("invalid facts: got %v", err)
	}
}

func TestBothContextEnds(t *testing.T) {
	t.Parallel()

	facts, policy := defaults(t)
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)

	defer cancel()

	_, err := Both(ctx, Rattle(helperPath), []byte("hang"), facts, policy)
	if !errors.Is(err, ErrChecker) {
		t.Errorf("got %v", err)
	}
}

func TestBothTimeCap(t *testing.T) { //nolint:paralleltest // it lowers a package variable
	saved := checkTimeout
	checkTimeout = 500 * time.Millisecond

	t.Cleanup(func() { checkTimeout = saved })

	start := time.Now()

	_, err := viaHelper(t, "hang")
	if !errors.Is(err, ErrChecker) {
		t.Errorf("got %v", err)
	}

	if took := time.Since(start); took < 400*time.Millisecond || took > 2*time.Second {
		t.Errorf("stopped after %v", took)
	}
}

func TestTimeBudget(t *testing.T) {
	t.Parallel()

	total := maxCheckMS*time.Millisecond + waitDelay
	if checkTimeout != maxCheckMS*time.Millisecond || total >= 10500*time.Millisecond {
		t.Errorf("budget %v", total)
	}
}

func TestCappedStops(t *testing.T) {
	t.Parallel()

	for name, chunks := range map[string][]int{
		"one over":     {257},
		"two chunks":   {200, 100},
		"exact":        {256},
		"single bytes": slicesOf(300, 1),
		"huge":         {1 << 20},
	} {
		cancelled := 0
		out := &capped{cancel: func() { cancelled++ }, buf: nil, over: false}

		for _, size := range chunks {
			written, err := out.Write(make([]byte, size))
			if err != nil || written != size {
				t.Errorf("%s: Write gives %d, %v", name, written, err)
			}
		}

		total := 0
		for _, size := range chunks {
			total += size
		}

		if len(out.buf) != min(total, maxCheckOut) || out.over != (total > maxCheckOut) ||
			(cancelled > 0) != out.over {
			t.Errorf("%s: kept %d, over %v, cancelled %d", name, len(out.buf), out.over, cancelled)
		}
	}
}

func slicesOf(count, value int) []int {
	out := make([]int, count)
	for i := range out {
		out[i] = value
	}

	return out
}
