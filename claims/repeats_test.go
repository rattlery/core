package claims_test

import (
	"maps"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
)

const memorySafe = "memory safe, no undefined behaviour"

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

	build := rulesLoad + `rattle_library(name = "demo")`
	tree := map[string]string{rootBuild: build, libFile: twoTypes}
	want := []string{memorySafe, "write total", "write", "write total.2", "write.2"}

	if got := packaged(t, tree); !slices.Equal(got, want) {
		t.Errorf("names %q, want %q", got, want)
	}

	tree[libFile] = twoTypes + "mod open;\n"
	tree["src/open.rt"] = openModule
	tree[rootBuild] = rulesLoad + `rattle_library(name = "demo", unproved_tests = ["open"])`
	want = []string{memorySafe, "write total", "write", "g"}

	if got := packaged(t, tree); !slices.Equal(got, want) {
		t.Errorf("beside what is left open: %q, want %q", got, want)
	}
}

const (
	openModule = "pub fn g() -> u8 ensures { result ≡ 2 } { 2 }"
	badLemma   = "lemmas/Bad.antt"
)

func library(folder, args, code string) map[string]string {
	name := strings.TrimSuffix(folder, "/")

	return map[string]string{
		folder + "BUILD.bazel": rulesLoad + `rattle_library(name = "` + name + `"` + args + ")",
		folder + "src/lib.rt":  code,
	}
}

func both(first, second map[string]string) map[string]string {
	out := map[string]string{}

	for _, tree := range []map[string]string{first, second} {
		maps.Copy(out, tree)
	}

	return out
}

func TestOnlyAListOfJustTheFilesIsTaken(t *testing.T) {
	t.Parallel()

	for specs, want := range map[string]bool{
		`["specs/A.antt", "lemmas/Bad.antt"]`:                                           true,
		`["lemmas/Bad.antt", "specs/A.antt"]`:                                           true,
		`["lemmas/Bad.antt"]`:                                                           false,
		`["lemmas/Bad.antt", "specs/A.antt", "specs/A.antt"]`:                           false,
		`["lemmas/Bad.antt", "specs/A.antt", "specs/B.antt"]`:                           false,
		`["lemmas/Bad.antt", ":specs/A.antt"]`:                                          false,
		`glob(["lemmas/Bad.antt", "specs/A.antt"])`:                                     false,
		`glob(["lemmas/Bad.antt"], exclude = [])`:                                       false,
		`["lemmas/Bad.antt"] + glob(["specs/A.antt"])`:                                  false,
		`glob(["lemmas/Bad.antt", "specs/A.antt"], exclude = [` + `"lemmas/Bad.antt"])`: false,
	} {
		tree := map[string]string{
			rootBuild: rulesLoad + `rattle_library(name = "demo", specs = ` + specs + ")",
			libFile:   source, badLemma: "pub bad : False", "specs/A.antt": "",
		}
		dir := files(t, tree)

		_, packaged := claims.Package(dir)
		_, located := claims.Locate(dir, "demo")
		_, single := claims.Bazel(dir)

		for from, err := range map[string]error{"Package": packaged, "Locate": located, "Bazel": single} {
			if (err == nil) != want {
				t.Errorf("%s of %s: %v", from, specs, err)
			}
		}
	}
}

func TestAListingLibraryChangesNothingBesideAnotherOne(t *testing.T) {
	t.Parallel()

	usual := library("a/", `, unproved = ["open"]`, source+"mod open;\n")
	usual["a/src/open.rt"] = openModule

	listing := library("b/", `, specs = [], unproved = ["open"]`, twoTypes+"mod open;\n")
	listing["b/src/open.rt"] = openModule

	alone, err := claims.Package(files(t, usual))
	if err != nil {
		t.Fatal(err)
	}

	got, err := claims.Package(files(t, both(usual, listing)))
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(got.Properties, alone.Properties) || len(got.Libraries) != 1 ||
		!slices.Equal(got.Unproved, alone.Unproved) {
		t.Errorf("got %+v, want %+v", got, alone)
	}

	if len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], `"b" is not claimed`) {
		t.Errorf("warnings %q", got.Warnings)
	}
}

func TestAListingLibraryIsClaimedWhereNoOtherIsProved(t *testing.T) {
	t.Parallel()

	got, err := claims.Package(files(t, both(
		library("a/", ", proved = False", source), library("b/", ", specs = []", source),
	)))
	if err != nil {
		t.Fatal(err)
	}

	if len(got.Libraries) != 2 || len(got.Warnings) != 0 {
		t.Fatalf("%d libraries, warnings %q", len(got.Libraries), got.Warnings)
	}

	proved := map[string]bool{}

	for _, prop := range got.Properties {
		name, _, _ := strings.Cut(prop.Covers, "::")
		proved[name+" "+prop.Status] = true
	}

	want := map[string]bool{"a assumed": true, "b proved": true}
	if !reflect.DeepEqual(proved, want) {
		t.Errorf("got %v", proved)
	}
}

func TestEveryReaderNamesAListingLibraryAlike(t *testing.T) {
	t.Parallel()

	for args, repeated := range map[string]bool{
		", specs = []":                       true,
		`, specs = [], unproved = ["open"]`:  false,
		`, proofs = [], unproved_tests = []`: true,
	} {
		tree := map[string]string{
			rootBuild:     rulesLoad + `rattle_library(name = "demo"` + args + ")",
			libFile:       twoTypes + "mod open;\n",
			"src/open.rt": openModule,
		}
		dir := files(t, tree)

		whole, err := claims.Package(dir)
		if err != nil {
			t.Fatal(err)
		}

		located, err := claims.Locate(dir, "demo")
		if err != nil {
			t.Fatal(err)
		}

		single, err := claims.Bazel(dir)
		if err != nil {
			t.Fatal(err)
		}

		if !reflect.DeepEqual(whole.Properties, located.Properties) ||
			!reflect.DeepEqual(whole.Properties, single.Properties) {
			t.Errorf("%s: %+v, %+v and %+v", args, whole, located, single)
		}

		if got := slices.Contains(propNames(whole.Properties), "write.2"); got != repeated {
			t.Errorf("%s: names %q", args, propNames(whole.Properties))
		}
	}
}

func TestAListingLibraryKeepsAllItsProperties(t *testing.T) {
	t.Parallel()

	const count = claims.MaxProperties/2 + 1

	long := "requires { " + strings.Repeat("a", 1000) + " } "
	tree := map[string]string{
		rootBuild: rulesLoad + `rattle_library(name = "demo", specs = [])`,
		libFile:   "fn f() " + long + manyEnsures(count) + "{}",
	}

	if got := packaged(t, tree); len(got) != count+1 {
		t.Errorf("%d properties", len(got))
	}
}

func TestRepeatsAreLeftOutTogetherWhenTheyDoNotFit(t *testing.T) {
	t.Parallel()

	const half = claims.MaxProperties / 2

	long := "requires { " + strings.Repeat("a", 1900) + " } "

	for name, one := range map[string]struct {
		clauses string
		count   int
		fit     bool
	}{
		"as many as fit": {clauses: manyEnsures(half - 1), count: half - 1, fit: true},
		"too many":       {clauses: manyEnsures(half), count: half, fit: false},
		"small enough":   {clauses: long + manyEnsures(900), count: 900, fit: true},
		"too large":      {clauses: long + manyEnsures(1100), count: 1100, fit: false},
	} {
		method := "{ fn f() " + one.clauses + "{} }\n"
		code := "impl A " + method + "impl B " + method
		tree := map[string]string{rootBuild: demoBuild, libFile: code}

		want := one.count + 1
		if one.fit {
			want += one.count
		}

		if got := packaged(t, tree); len(got) != want {
			t.Errorf("%s: %d properties, want %d", name, len(got), want)
		}
	}
}

func allocated(run func()) uint64 {
	var before, after runtime.MemStats

	runtime.ReadMemStats(&before)
	run()
	runtime.ReadMemStats(&after)

	return after.TotalAlloc - before.TotalAlloc
}

// Counts the bytes allocated for two sizes, which no busy machine changes.
//
//nolint:paralleltest // the memory of other tests would count
func TestHeadingCostIsLinear(t *testing.T) {
	const (
		growth = 8
		small  = 64 << 10
		most   = 900
	)

	for name, code := range map[string]func(size int) string{
		"const arguments in braces": func(size int) string {
			return "impl A<" + strings.Repeat("{1},", size/4) + "> {}"
		},
		"modules below a long name": func(size int) string {
			return "impl " + strings.Repeat("a", size/2) + " {" + strings.Repeat("mod b{}", size/14) + "}"
		},
		"nested modules": func(size int) string {
			depth := most * size / (growth * small)

			return "mod " + strings.Repeat("a", size) + " {" + strings.Repeat("mod b{", depth) +
				strings.Repeat("}", depth+1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			cost := func(size int) uint64 {
				dir := writeTree(t, map[string]string{libFile: code(size)})

				return allocated(func() { claims.SourceProperties(dir, "demo", nil, nil) })
			}

			first := cost(small)
			if last := cost(growth * small); last > 2*growth*first {
				t.Errorf("%d times the text took %d bytes, not %d", growth, last, first)
			}
		})
	}
}

//nolint:paralleltest // the memory of other tests would count
func TestListingLibrariesStopAtTheCap(t *testing.T) {
	const count = 16

	cost := func(args string) uint64 {
		tree := map[string]string{}

		for idx := range count {
			tree = both(tree, library(
				"l"+strconv.Itoa(idx)+"/", args,
				"fn f() "+manyEnsures(claims.MaxProperties-1)+"{}",
			))
		}

		dir := writeTree(t, tree)

		return allocated(func() {
			got, err := claims.Package(dir)
			if err != nil || len(got.Properties) <= claims.MaxProperties {
				t.Errorf("%d properties, %v", len(got.Properties), err)
			}
		})
	}

	usual, listing := cost(""), cost(", specs = []")
	if listing > 2*usual {
		t.Errorf("listing libraries took %d bytes and usual ones %d", listing, usual)
	}
}
