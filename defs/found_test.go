package defs_test

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/rattlery/core/defs"
)

const found = `abbrev pub one : ℕ
one = 1

abbrev hidden : ℕ
hidden = 2

mod Inner where
  pub two : ℕ
  two = 2

pub mod Over {A : Type} (x : A) where
  pub same : x ≡ x
  unfolding one
  same = let y = x in refl

pub mod Plain where
  pub bare : (n : ℕ) → n ≡ n

pub data Unit : Type 0 where
  unit : Unit
`

func byName(set *defs.Set) map[string]defs.Def {
	out := map[string]defs.Def{}
	all := set.Defs()

	for at := range all {
		out[strings.TrimPrefix(all[at].Name, "Rattle.hex.specs.A.")] = all[at]
	}

	return out
}

func TestDefPublicOrNot(t *testing.T) {
	t.Parallel()

	read := byName(pkg(ownFile, found))
	for name, want := range map[string]bool{
		"one": true, "hidden": false, "Inner.two": false, "Over.same": true,
	} {
		if read[name].Pub != want {
			t.Errorf("%s: got %t", name, !want)
		}
	}
}

func TestDefStatementHoldsNoBody(t *testing.T) {
	t.Parallel()

	read := byName(pkg(ownFile, found))
	for name, want := range map[string]string{
		"one":        "abbrev pub one : ℕ",
		"Over.same":  "  pub same : x ≡ x",
		"Plain.bare": "  pub bare : (n : ℕ) → n ≡ n",
		"Unit":       "pub data Unit : Type 0 where\n  unit : Unit",
	} {
		if got := read[name].Statement; got != want {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

func TestDefWithinNamesTheBlockParameters(t *testing.T) {
	t.Parallel()

	read := byName(pkg(ownFile, found))
	want := []string{"pub mod Over {A : Type} (x : A) where"}

	if got := read["Over.same"].Within; !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}

	if got := read["Plain.bare"].Within; len(got) != 0 {
		t.Errorf("got %q", got)
	}
}

func TestResolveNamesEveryPlace(t *testing.T) {
	t.Parallel()

	contract := "specs.A.one × α × specs.A.one"
	refs := pkg(ownFile, found).Resolve("src/lib.rt", "", contract)[0]
	got := make([]int, 0, len(refs))

	for at := range refs {
		ref := &refs[at]
		got = append(got, ref.At)

		if !strings.HasPrefix(contract[ref.At:], ref.Text) || ref.Path != "" {
			t.Errorf("got %+v", ref)
		}
	}

	if want := []int{0, strings.LastIndex(contract, "specs")}; !slices.Equal(got, want) {
		t.Errorf("got %v", got)
	}
}

func TestResolveLeavesNamesToOtherLibraries(t *testing.T) {
	t.Parallel()

	set := defs.Read(map[string][]byte{
		buildFile: []byte(
			`rattle_library(name = "hex", deps = ["@one//:json", "@two//:json"])`,
		),
		"json/BUILD":        []byte(`rattle_library(name = "json")`),
		"json/specs/A.antt": []byte(found),
		"left/BUILD":        []byte(`rattle_library(name = "twice")`),
		"right/BUILD":       []byte(`rattle_library(name = "twice")`),
		ownFile:             []byte(found),
	})
	source := "ghost { from Rattle.std use List };\n" +
		"ghost { use Rattle.json.specs.A as json };\n" +
		"ghost { use Rattle.twice.specs.A as twice };"
	contract := "List.nil × json.one × twice.one × specs.A.hidden × specs.A.gone"
	got := make([]string, 0, 1)

	for _, ref := range set.Resolve("src/lib.rt", source, contract)[0] {
		got = append(got, ref.Text+"="+ref.Path+ref.Def.Name)
	}

	if want := []string{"List.nil=Rattle.std.List.nil"}; !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}

	got2, sure := set.Libraries()
	if !sure || !slices.Equal(got2, []string{"hex", "json"}) {
		t.Errorf("got %q, sure %t", got2, sure)
	}
}

func TestFindGivesOnlyASurePublicDefinition(t *testing.T) {
	t.Parallel()

	set := pkg(ownFile, found)
	if one, ok := set.Find("Rattle.hex.specs.A.one"); !ok || one.Kind != defs.KindAbbrev {
		t.Errorf("got %+v", one)
	}

	left := pkg(ownFile, found, "specs/B.antt", "\x00")

	for _, path := range []string{
		"Rattle.hex.specs.A.hidden", "Rattle.hex.specs.A.gone", strings.Repeat("a.", 1<<20),
	} {
		if _, ok := set.Find(path); ok {
			t.Errorf("found %.40s", path)
		}
	}

	if _, ok := left.Find("Rattle.hex.specs.A.one"); ok {
		t.Error("found beside a file that was left out")
	}
}

func TestReadALongNumberButNoLongPath(t *testing.T) {
	t.Parallel()

	number := strings.Repeat("3", 1000)
	set := pkg(ownFile, found+"\npub pi : ℕ\npi = "+number+"\n")

	if _, ok := set.Find("Rattle.hex.specs.A.one"); !ok || len(set.Skipped) != 0 {
		t.Errorf("got %q", set.Skipped)
	}

	names := make([]string, 10000)
	for at := range names {
		names[at] = "n" + strconv.Itoa(at)
	}

	long := strings.Repeat("1.", 1<<18) + "1"

	quick(t, func() { pkg(ownFile, "from "+long+" use "+strings.Join(names, ", ")+"\n") })
}

func TestDefWithinCutsALongHead(t *testing.T) {
	t.Parallel()

	head := "pub mod M (x : ℕ" + strings.Repeat(" → ℕ", 40000) + ") where\n"
	read := pkg(ownFile, head+"  pub one : ℕ\n  one = 1\n").Defs()

	if len(read) != 1 || len(read[0].Within) != 1 {
		t.Fatalf("got %d definitions", len(read))
	}

	got := read[0].Within[0]
	if utf8.RuneCountInString(got) != 513 || !strings.HasSuffix(got, "…") {
		t.Errorf("got %d bytes", len(got))
	}
}

func TestDefStatementStopsAtALineOfItsBody(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]string{
		"pub one : y ≡ y\n  unfolding y\n  one = refl\n":  "pub one : y ≡ y",
		"pub one : ℕ\n  one = 1\n":                        "pub one : ℕ",
		"pub one : let y = 1 in\n  y ≡ y\n  one = refl\n": "pub one : let y = 1 in\n  y ≡ y",
	} {
		if got := pkg(ownFile, text).Defs()[0].Statement; got != want {
			t.Errorf("got %q", got)
		}
	}
}

func TestNoPathWhereABuildFileIsNotUnderstood(t *testing.T) {
	t.Parallel()

	for _, build := range []string{
		`load(":d.bzl", "my_lib")` + "\n" + `my_lib(name = "json")`,
		`load("@rattle//rattle:defs.bzl", lib = "rattle_library")` + "\n" + `lib(name = "json")`,
		`[rattle_library(name = n) for n in ["json"]]`,
		`rattle_library(name = "json"`,
		`rattle_library(name = "` + strings.Repeat("n", 257) + `")`,
	} {
		set := defs.Read(map[string][]byte{buildFile: []byte(build)})
		got := set.Resolve("src/lib.rt", "ghost { use Rattle.json.specs.A as json };", "json.one")[0]

		if _, sure := set.Libraries(); sure || len(got) != 0 {
			t.Errorf("%s: sure %t, got %+v", build, sure, got)
		}
	}

	if _, sure := pkg(ownFile, found).Libraries(); !sure {
		t.Error("not sure of a plain BUILD file")
	}
}

func TestResolveNoLinkToALibraryNameOutsideEveryLibrary(t *testing.T) {
	t.Parallel()

	for _, file := range []string{"Rattle/std/List.antt", "Rattle.std.List.antt"} {
		set := defs.Read(map[string][]byte{
			buildFile:   []byte("x()"),
			"hex/BUILD": []byte(hexBuild),
			file:        []byte("pub data List : Type 0 where\n  nil : List\n"),
		})
		source := "ghost { from Rattle.std.List use List };"

		for _, ref := range set.Resolve("hex/src/lib.rt", source, "List.nil")[0] {
			if ref.Def.Name != "" {
				t.Errorf("%s: got %s", file, ref.Def.Name)
			}
		}

		if _, ok := set.Find("Rattle.std.List.List"); ok {
			t.Errorf("%s: found", file)
		}
	}
}

func TestResolveSkipsALongContractName(t *testing.T) {
	t.Parallel()

	contract := "specs.A" + strings.Repeat(".a", 125) + " × specs.A.one"
	if got := pkg(ownFile, found).Resolve("src/lib.rt", "", contract)[0]; len(got) != 1 {
		t.Errorf("got %d refs", len(got))
	}
}

func TestReadNameLimitCountsCharacters(t *testing.T) {
	t.Parallel()

	for count, skipped := range map[int]int{256: 0, 257: 1} {
		set := pkg(ownFile, "pub "+strings.Repeat("é", count)+" : ℕ\n")
		if len(set.Skipped) != skipped {
			t.Errorf("%d: got %q", count, set.Skipped)
		}
	}
}

func TestLibrariesLeavesOutNamesDeclaredTwice(t *testing.T) {
	t.Parallel()

	set := defs.Read(map[string][]byte{
		buildFile: []byte(`
rattle_library(name = "hex")
rattle_library(name = "twice")
rattle_library(name = "twice")
rattle_binary(name = "run")
rattle_binary(name = "run")
rattle_binary(name = "hex")`),
		"left/BUILD":  []byte(`rattle_library(name = "wrong")`),
		"right/BUILD": []byte(`rattle_library(name = "wrong")`),
		"bin/BUILD":   []byte(`rattle_binary(name = "tool")`),
	})

	if got, sure := set.Libraries(); !sure || !slices.Equal(got, []string{"hex"}) {
		t.Errorf("got %q, sure %t", got, sure)
	}
}

func TestDefStatementKeepsATypeThatStartsALineWithItsName(t *testing.T) {
	t.Parallel()

	const signature = "pub size : (size : ℕ) →\n  size ≡ size"

	for _, equation := range []string{"size n = {==}", "size = λ n → {==}"} {
		read := pkg(ownFile, signature+"\n"+equation+"\n").Defs()
		if len(read) != 1 || read[0].Statement != signature {
			t.Errorf("%s: got %+v", equation, read)
		}
	}
}

func TestReadStopsWhereTheDefinitionsShowTooMuch(t *testing.T) {
	t.Parallel()

	var source strings.Builder

	depth := 8

	for at := range depth {
		indent := strings.Repeat("  ", at)
		fmt.Fprintf(&source, "%spub mod %s where\n", indent, strings.Repeat("𝕏", 250))
	}

	indent := strings.Repeat("  ", depth)

	for at := range 3000 {
		fmt.Fprintf(&source, "%spub a%d : ℕ\n%sa%d = 0\n", indent, at, indent, at)
	}

	set := pkg(ownFile, source.String(), "specs/B.antt", "pub b : ℕ\nb = 0\n")
	shown := 0

	read := set.Defs()
	for at := range read {
		shown += len(read[at].Name) + len(read[at].Statement)
	}

	if shown == 0 || shown > 16<<20 || len(set.Skipped) != 2 {
		t.Errorf("got %d definitions, %d bytes, %q", len(read), shown, set.Skipped)
	}
}
