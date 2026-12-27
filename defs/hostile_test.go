package defs_test

import (
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/defs"
)

const byteDef = "abbrev pub byte : ℕ\nbyte = 0\n"

func value(body string) *defs.Set {
	return pkg(ownFile, "abbrev pub g : String\ng = "+body+"\n")
}

func quiet(one, two *defs.Set) bool {
	report := defs.Diff(one, two)

	return len(report.Changes)+len(report.Removed)+len(report.Incomplete) == 0
}

func TestReadOtherSpaceAlone(t *testing.T) {
	t.Parallel()

	for _, line := range []string{"\xc2\xa0", "\f", "\v", "\xe2\x80\xa8", "\xe3\x80\x80"} {
		if got := pkg(ownFile, line+"\n"+byteDef).Defs(); len(got) != 1 {
			t.Errorf("%q: got %v", line, got)
		}
	}
}

func TestDiffStringAtALineEnd(t *testing.T) {
	t.Parallel()

	for _, body := range []string{`"delete"`, "f\n  \"delete\""} {
		if quiet(value(body), value(strings.Replace(body, "delete", "keep", 1))) {
			t.Errorf("%q: nothing reported", body)
		}
	}
}

func TestDiffOtherSpaces(t *testing.T) {
	t.Parallel()

	for _, one := range [][2]string{{"«a  b»", "«a b»"}, {"f x", "f\xc2\xa0x"}} {
		if quiet(value(one[0]), value(one[1])) {
			t.Errorf("%q: nothing reported", one)
		}
	}
}

func TestDiffRustThroughLibraryAlias(t *testing.T) {
	t.Parallel()

	version := func(head, field string) *defs.Set {
		return defs.Read(map[string][]byte{
			buildFile:    []byte(hexBuild),
			"src/lib.rt": []byte("pub struct Frame { a: " + field + " }"),
			ownFile:      []byte(head + "\nabbrev pub g : Type 0\ng = h.types.Frame\n"),
		})
	}

	for _, head := range []string{"use Rattle.hex as h", "from Rattle use hex as h"} {
		if quiet(version(head, "u8"), version(head, "u64")) {
			t.Errorf("%q: nothing reported", head)
		}
	}
}

func TestDiffDependencySwapped(t *testing.T) {
	t.Parallel()

	version := func(repo string) *defs.Set {
		return defs.Read(map[string][]byte{
			buildFile: []byte(`rattle_library(name = "hex", deps = ["@` + repo + `//:dep"])`),
		})
	}

	if quiet(version("good"), version("evil")) {
		t.Error("nothing reported")
	}
}

func TestResolveNoLinkToAFixtureNamedLikeADependency(t *testing.T) {
	t.Parallel()

	set := defs.Read(map[string][]byte{
		buildFile:                 []byte(`rattle_library(name = "hex", deps = ["@json//:json"])`),
		"tests/fx/BUILD":          []byte(`rattle_library(name = "json")`),
		"tests/fx/specs/Lib.antt": []byte(byteDef),
	})

	if got := linked(set, "j.byte", "ghost { use Rattle.json.specs as j };"); len(got) != 0 {
		t.Errorf("got %q", got)
	}
}

func TestResolveGhostBlockStartingWithOpen(t *testing.T) {
	t.Parallel()

	set := pkg("specs/Lib.antt", byteDef, "specs/Other.antt", byteDef)
	source := "ghost { open Foo\n use Rattle.hex.specs.Other as specs };"

	if got := linked(set, "specs.byte", source); len(got) != 0 {
		t.Errorf("got %q", got)
	}
}

func TestResolveNoLinkToAMaskedName(t *testing.T) {
	t.Parallel()

	set := pkg("specs/Lib.antt", "abbrev pub «ab» : ℕ\n«ab» = 0\nabbrev pub f : ℕ\nf = 0\n")

	for _, contract := range []string{"specs.«cd»", "specs.f' 'x'"} {
		if got := linked(set, contract); len(got) != 0 {
			t.Errorf("%q: got %q", contract, got)
		}
	}

	if got := linked(set, "(specs.f)"); !slices.Equal(got, []string{"specs.f=specs.f"}) {
		t.Errorf("got %q", got)
	}
}

//nolint:paralleltest // it counts what the whole process allocates
func TestLargeInputsStayInLine(t *testing.T) {
	members := strings.Repeat(" m : T\n", 5000)
	list := strings.Repeat("a, ", 3000) + "a"
	inputs := []string{
		"data " + strings.Repeat("N", 200_000) + " where\n" + members,
		"from " + strings.Repeat("p.", 50_000) + "q use " + list + "\n",
	}

	var before, after runtime.MemStats

	runtime.ReadMemStats(&before)

	for _, input := range inputs {
		if set := pkg(ownFile, input); len(set.Skipped) == 0 {
			t.Error("nothing skipped")
		}
	}

	quick(t, func() {
		set := pkg("specs/Lib.antt", byteDef)
		for _, source := range []string{"fn a ", "fn a(", "ghost {"} {
			linked(set, "x", strings.Repeat(source, 150_000))
		}
	})

	runtime.ReadMemStats(&after)

	if spent := after.TotalAlloc - before.TotalAlloc; spent > allocLimit {
		t.Errorf("allocated %d bytes", spent)
	}
}

func TestReadATabWithNoCode(t *testing.T) {
	t.Parallel()

	for _, text := range []string{"\t", "-- c\n\t\n", "/- c -/\t"} {
		if got := pkg(ownFile, text).Defs(); len(got) != 0 {
			t.Errorf("%q: got %v", text, got)
		}
	}
}
