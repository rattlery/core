package recheck_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/recheck"
)

// The claims that a release without these repeats and lists made of the same source.
const publishedClaims = `[
{"name":"memory safe, no undefined behaviour","status":"proved","covers":"demo"},
{"name":"write total","status":"proved","says":"Never panics and always ends",
"covers":"demo::write","statement":"#[total]"},
{"name":"write","status":"proved","says":"Whenever write returns, this holds of its result",
"covers":"demo::write","statement":"ensures { result ≡ out }"},
{"name":"twice.1","status":"proved","says":"Whenever twice returns, this holds of its result",
"covers":"demo::twice","statement":"ensures { result ≡ x }"},
{"name":"twice.2","status":"proved","says":"Whenever twice returns, this holds of its result",
"covers":"demo::twice","statement":"ensures { result ≡ x }"}
]`

const publishedSource = `pub struct A;
pub struct B;

impl A {
    #[total]
    pub fn write(&mut self, out: u8) -> u8
        ensures { result ≡ out }
    { out }
}

impl B {
    #[total]
    pub fn write(&mut self, out: u8) -> u8
        ensures { result ≡ out }
    { out }
}

pub fn twice(x: u8) -> u8
    ensures { result ≡ x }
    ensures { result ≡ x }
{ x }
`

func TestPublishedClaimsStillMatch(t *testing.T) {
	t.Parallel()

	dir := published(t)

	var before []claims.Property

	err := json.Unmarshal([]byte(publishedClaims), &before)
	if err != nil {
		t.Fatal(err)
	}

	now, err := claims.Package(dir)
	if err != nil {
		t.Fatal(err)
	}

	statuses := make([]recheck.Status, 0, len(before))

	for idx := range now.Libraries {
		statuses = append(statuses, recheck.BazelStatuses(&now.Libraries[idx])...)
	}

	if len(statuses) <= len(before) {
		t.Fatalf("nothing gained: %v", statuses)
	}

	verdict, checked, err := recheck.Check(before, statuses)
	if err != nil || verdict != recheck.Match {
		t.Fatalf("%v %v", verdict, err)
	}

	for _, prop := range checked {
		if !prop.Proved {
			t.Errorf("%q is not proved", prop.Name)
		}
	}
}

// published writes the source that the claims were read from.
func published(t *testing.T) string {
	t.Helper()

	const load = `load("@rattle//bazel:rules.bzl", "rattle_library")` + "\n"

	dir := t.TempDir()
	for name, text := range map[string]string{
		"BUILD": load + `rattle_library(name = "demo")` + "\n" +
			`rattle_library(name = "extra", proofs = ["proofs/Lib.antt"])`,
		"src/lib.rt":      publishedSource,
		"proofs/Lib.antt": "",
	} {
		path := filepath.Join(dir, name)

		err := os.MkdirAll(filepath.Dir(path), 0o700)
		if err == nil {
			err = os.WriteFile(path, []byte(text), 0o600)
		}

		if err != nil {
			t.Fatal(err)
		}
	}

	return dir
}
