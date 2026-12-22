package recheck_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/recheck"
)

func prop(name string, proved bool) recheck.Property {
	return recheck.Property{Name: name, Proved: proved}
}

func TestDiffering(t *testing.T) {
	t.Parallel()

	want := []claims.Property{
		claim("a", "proved"), claim("b", "assumed"), claim("c", "proved"), claim("d", "proved"),
	}

	cases := []struct {
		name    string
		outcome recheck.Outcome
		checked []recheck.Property
		names   []string
	}{
		{
			"none", recheck.Match,
			[]recheck.Property{prop("a", true), prop("b", false), prop("c", true), prop("d", true)},
			nil,
		},
		{
			"one", recheck.Differ,
			[]recheck.Property{prop("a", true), prop("b", true), prop("c", false), prop("d", true)},
			[]string{"c"},
		},
		{
			"several in claim order",
			recheck.Differ,
			[]recheck.Property{
				prop("d", false),
				prop("c", false),
				prop("b", true),
				prop("a", false),
			},
			[]string{"a", "c", "d"},
		},
	}

	for _, row := range cases {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()

			names, err := recheck.Differing(want, row.checked)
			if err != nil || !slices.Equal(names, row.names) {
				t.Fatalf("got %q %v, want %q", names, err, row.names)
			}

			out, err := recheck.Compare(want, row.checked)
			if err != nil || out != row.outcome {
				t.Fatalf("compare got %v %v, want %v", out, err, row.outcome)
			}
		})
	}
}

func TestDifferingWhenNothingIsClaimedProved(t *testing.T) {
	t.Parallel()

	want := []claims.Property{claim("a", "assumed"), claim("b", "assumed")}
	status := func(name, word string) recheck.Status {
		return recheck.Status{
			Name:      name,
			Status:    word,
			Says:      "",
			Scope:     "",
			Covers:    "",
			Statement: "",
		}
	}

	for _, row := range []struct {
		name     string
		outcome  recheck.Outcome
		statuses []recheck.Status
	}{
		{"all proved", recheck.Match, []recheck.Status{status("a", "accepted"), status("b", "admitted")}},
		{"one refused", recheck.Differ, []recheck.Status{status("a", "accepted"), status("b", "failed")}},
		{"one missing", recheck.Differ, []recheck.Status{status("a", "accepted")}},
		{"proof refused", recheck.Differ, nil},
	} {
		out, _, err := recheck.Check(want, row.statuses)
		if err != nil || out != row.outcome {
			t.Errorf("%s: got %v %v, want %v", row.name, out, err, row.outcome)
		}
	}
}

func TestDifferingErrorsLikeCompare(t *testing.T) {
	t.Parallel()

	want := claimed("a", "b")

	cases := [][]recheck.Property{
		{prop("a", true)},
		{prop("a", true), prop("c", true)},
		{prop("a", true), prop("a", true)},
	}

	for _, checked := range cases {
		_, err := recheck.Differing(want, checked)
		_, cmpErr := recheck.Compare(want, checked)

		if err == nil || cmpErr == nil ||
			!errors.Is(err, errors.Unwrap(cmpErr)) && err.Error() != cmpErr.Error() {
			t.Fatalf("got %v and %v for %+v", err, cmpErr, checked)
		}
	}

	_, err := recheck.Differing(nil, nil)
	if !errors.Is(err, recheck.ErrNoClaims) {
		t.Fatalf("got %v", err)
	}
}
