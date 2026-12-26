package defs_test

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rattlery/core/defs"
)

const (
	buildFile = "BUILD"
	hexBuild  = `rattle_library(name = "hex")`
	twinFile  = "specs/Twin.antt"
)

func linked(set *defs.Set, contract string, params map[string]bool, imports ...string) []string {
	refs := set.Resolve("src/lib.rt", contract, imports, params)
	out := make([]string, 0, len(refs))

	for _, ref := range refs {
		out = append(out, ref.Text+"="+strings.TrimPrefix(ref.Def.Name, "Rattle.hex."))
	}

	return out
}

func TestReExportsEveryWay(t *testing.T) {
	t.Parallel()

	const count = 1000

	var all strings.Builder
	for at := range count {
		fmt.Fprintf(&all, "pub from Rattle.hex.specs.M%d use *\n", at)
	}

	package1 := map[string][]byte{buildFile: []byte(hexBuild)}
	for at := range count {
		package1[fmt.Sprintf("specs/M%d.antt", at)] = fmt.Appendf(
			nil, "%sabbrev pub x%d : ℕ\nx%d = missing%d\n", all.String(), at, at, at,
		)
	}

	start := time.Now()
	set := defs.Read(package1)
	defs.Diff(set, set)
	linked(set, "specs.M0.nothing", nil)

	if spent := time.Since(start); spent > 20*time.Second {
		t.Errorf("took %s", spent)
	}
}

func TestResolveAliasOfTwoModules(t *testing.T) {
	t.Parallel()

	got := linked(defs.Read(files(twin)), "m.byte", nil,
		"use Rattle.hex.specs.Other as m", "use Rattle.hex.specs.Twin as m")
	if len(got) != 0 {
		t.Errorf("got %q", got)
	}
}

func TestResolveLargeContract(t *testing.T) {
	t.Parallel()

	contract := "specs.byte " + strings.Repeat(" ", defs.MaxContractBytes)
	if got := linked(defs.Read(files(twin)), contract, nil); len(got) != 0 {
		t.Errorf("got %q", got)
	}
}

//nolint:paralleltest // it counts what the whole process allocates
func TestDiffOneNameOftenDefined(t *testing.T) {
	line := "abbrev pub same : ℕ\nsame = " + strings.Repeat("1 + ", 50) + "1\n"
	set := defs.Read(map[string][]byte{"a.antt": []byte(strings.Repeat(line, 3000))})

	var before, after runtime.MemStats

	runtime.ReadMemStats(&before)
	defs.Diff(set, set)
	runtime.ReadMemStats(&after)

	if spent := after.TotalAlloc - before.TotalAlloc; spent > 200<<20 {
		t.Errorf("allocated %d bytes", spent)
	}
}

func TestResolveMembers(t *testing.T) {
	t.Parallel()

	contract := "specs.Sorted.nil × specs.Frame.Head.size × specs.Sorted.no"
	got := linked(defs.Read(files(twin)), contract, nil)
	want := []string{
		"specs.Frame.Head.size=specs.Twin.Frame.Head",
		"specs.Sorted.nil=specs.Twin.Sorted",
	}

	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

func TestResolveUniversesAndParams(t *testing.T) {
	t.Parallel()

	text := files(twin)
	text["specs/Lib.antt"] = []byte("pub mod Twin\n\npub from Rattle.hex.specs.Twin {𝓁} use *\n")
	set := defs.Read(text)

	only := linked(set, "specs.byte x", nil)
	if !slices.Equal(only, []string{"specs.byte=specs.Twin.byte"}) {
		t.Errorf("got %q", only)
	}

	source := "ghost { from Rattle.hex.specs.Twin {𝓁} use byte, encode };\n" +
		"struct S { encode: u8 }\nfn f<F: Fn(u8) -> u8>(byte: u8) {}"
	got := linked(set, "byte × encode", defs.Params(source), defs.Imports(source)...)

	if !slices.Equal(got, []string{"encode=specs.Twin.encode"}) {
		t.Errorf("got %q", got)
	}
}

func TestResolveOwnProofs(t *testing.T) {
	t.Parallel()

	version := func(top string) *defs.Set {
		return defs.Read(map[string][]byte{
			buildFile:         []byte(hexBuild),
			"proofs/Low.antt": []byte("abbrev pub top : ℕ\ntop = " + top + "\n"),
			twinFile: []byte(
				"use crate.proofs.Low as low\n\nabbrev pub two : ℕ\ntwo = low.top\n",
			),
		})
	}
	set, newer := version("0"), version("1")

	if got := defs.Diff(set, newer); len(got) != 2 {
		t.Errorf("got %v", got)
	}

	got := linked(set, "low.top", nil, "use Rattle.hex.crate.proofs.Low as low")
	if !slices.Equal(got, []string{"low.top=crate.proofs.Low.top"}) {
		t.Errorf("got %q", got)
	}
}
