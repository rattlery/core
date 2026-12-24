package claims_test

import (
	"slices"
	"testing"

	"github.com/rattlery/core/claims"
)

const twoTypes = `pub struct A;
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
`

func propNames(props []claims.Property) []string {
	names := make([]string, 0, len(props))
	for _, prop := range props {
		names = append(names, prop.Name)
	}

	return names
}

func packaged(t *testing.T, tree map[string]string) []string {
	t.Helper()

	got, err := claims.Package(files(t, tree))
	if err != nil {
		t.Fatal(err)
	}

	return propNames(got.Properties)
}

func TestMethodsOfTwoTypesStayApart(t *testing.T) {
	t.Parallel()

	const safe = "memory safe, no undefined behaviour"

	build := rulesLoad + `rattle_library(name = "demo")`
	tree := map[string]string{rootBuild: build, libFile: twoTypes}
	want := []string{safe, "write total", "write", "write total.2", "write.2"}

	if got := packaged(t, tree); !slices.Equal(got, want) {
		t.Errorf("names %q, want %q", got, want)
	}

	tree[libFile] = twoTypes + "mod open;\n"
	tree["src/open.rt"] = "pub fn g() -> u8 ensures { result ≡ 2 } { 2 }"
	tree[rootBuild] = rulesLoad + `rattle_library(name = "demo", unproved_tests = ["open"])`
	want = []string{safe, "write total", "write", "g"}

	if got := packaged(t, tree); !slices.Equal(got, want) {
		t.Errorf("beside what is left open: %q, want %q", got, want)
	}
}

func listed(proofs string) map[string]string {
	return map[string]string{
		"a/BUILD.bazel":      rulesLoad + `rattle_library(name = "a", proofs = ` + proofs + `)`,
		"a/src/lib.rt":       source,
		"a/proofs/Lib.antt":  "",
		"a/proofs/More.antt": "",
		"b/BUILD.bazel":      rulesLoad + `rattle_library(name = "b")`,
		"b/src/lib.rt":       source,
	}
}

func TestAListOfEveryProofIsTaken(t *testing.T) {
	t.Parallel()

	before := packaged(t, listed(`["proofs/Lib.antt"]`))
	got := packaged(t, listed(`["proofs/More.antt", "proofs/Lib.antt"]`))

	if len(got) <= len(before) || !slices.Equal(got[:len(before)], before) {
		t.Fatalf("names %q, want %q and more after them", got, before)
	}

	if !slices.Contains(got, "a::memory safe, no undefined behaviour") {
		t.Errorf("names %q", got)
	}
}
