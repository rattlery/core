package recheck_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/recheck"
)

const (
	covered       = "one"
	acceptedState = "accepted"
	coveredName   = "one::f"
)

// oldAndNew gives what one library claimed when it was planned alone, and the plans of both.
func oldAndNew(t *testing.T) ([]claims.Property, []claims.Plan) {
	t.Helper()

	dir := t.TempDir()

	for _, name := range []string{covered, secondName} {
		folder := filepath.Join(dir, name, "src")

		err := os.MkdirAll(folder, 0o750)
		if err != nil {
			t.Fatal(err)
		}

		for file, text := range map[string]string{
			"../BUILD.bazel": "load(\"@rattle//bazel:rules.bzl\", \"rattle_library\")\n" +
				"rattle_library(name = \"" + name + "\")\n",
			"lib.rt": "pub fn f() -> u8 ensures { result ≡ 1 } { 1 }\n",
		} {
			err = os.WriteFile(filepath.Join(folder, file), []byte(text), 0o600)
			if err != nil {
				t.Fatal(err)
			}
		}
	}

	alone, err := claims.Bazel(filepath.Join(dir, covered))
	if err != nil {
		t.Fatal(err)
	}

	bundle, err := claims.Package(dir)
	if err != nil {
		t.Fatal(err)
	}

	return alone.Properties, bundle.Libraries
}

func TestClaimsUnderOldNames(t *testing.T) {
	t.Parallel()

	old, plans := oldAndNew(t)

	for refused, want := range map[string]bool{"": true, "two": true, covered: false} {
		var statuses []recheck.Status

		for idx := range plans {
			if plans[idx].Library != refused {
				statuses = append(statuses, recheck.BazelStatuses(&plans[idx])...)
			}
		}

		got, _, err := recheck.Judge(old, statuses)
		if err != nil || len(got) != len(old) {
			t.Fatalf("%v %v", got, err)
		}

		for _, prop := range got {
			if prop.Proved != want {
				t.Errorf("refused %q: %q proved %v", refused, prop.Name, prop.Proved)
			}
		}
	}
}

func TestAnOldNameIsNeverGuessed(t *testing.T) {
	t.Parallel()

	declared := func(name, scope string) recheck.Status {
		return recheck.Status{
			Name:      name,
			Status:    acceptedState,
			Covers:    coveredName,
			Scope:     scope,
			Says:      "",
			Statement: "",
		}
	}

	for name, one := range map[string]struct {
		covers   string
		statuses []recheck.Status
	}{
		"no covers": {covers: "", statuses: []recheck.Status{declared(coveredName, "")}},
		"two fit": {
			covers:   coveredName,
			statuses: []recheck.Status{declared(coveredName, ""), declared("two::f", "")},
		},
		"a new assumption": {
			covers:   coveredName,
			statuses: []recheck.Status{declared(coveredName, "assumes x")},
		},
	} {
		got, _, err := recheck.Judge(
			[]claims.Property{
				{
					Name:      "f",
					Status:    provedStatus,
					Says:      "",
					Scope:     "",
					Covers:    one.covers,
					Statement: "",
				},
			},
			one.statuses,
		)
		if err != nil || got[0].Proved {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
}
