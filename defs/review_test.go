package defs_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rattlery/core/defs"
)

const (
	loneFile = "a.antt"
	ownFile  = "specs/A.antt"
)

func pkg(texts ...string) *defs.Set {
	files := map[string][]byte{buildFile: []byte(hexBuild)}
	for pair := range slices.Chunk(texts, len([]string{"file", "text"})) {
		files[pair[0]] = []byte(strings.Join(pair[1:], ""))
	}

	return defs.Read(files)
}

func changed(report defs.Report) []string {
	out := make([]string, 0, len(report.Changes))
	for _, one := range report.Changes {
		out = append(out, strings.TrimPrefix(one.Name, "Rattle.hex.specs."))
	}

	return out
}

func quick(t *testing.T, run func()) {
	t.Helper()

	start := time.Now()

	run()

	if spent := time.Since(start); spent > 30*time.Second {
		t.Errorf("took %s", spent)
	}
}

func TestOpenBracketsEnd(t *testing.T) {
	t.Parallel()

	for _, line := range []string{"mutual (\n", "mod a where {\n"} {
		quick(t, func() {
			set := pkg(loneFile, strings.Repeat(line, 8000))
			if !defs.Diff(set, set).Incomplete {
				t.Errorf("%q is not incomplete", line)
			}
		})
	}
}

func TestDiffChangedMeaning(t *testing.T) {
	t.Parallel()

	const use = "from std.a use g\nabbrev pub f : ℕ → ℕ\nf n = g n\n"

	for _, one := range []struct{ file, before, from, to string }{
		{"lemmas/H.antt", "pick : ℕ → Color\npick n = Color.red\n", "red", "blue"},
		{ownFile, "mk : (n : ℕ) → Σ m : ℕ, m ≤ n\nmk n = (0, a)\n", "(0, a)", "(n, b)"},
		{ownFile, "small : (n : ℕ) → let m = n + 1; m < 5\nsmall n = refl\n", "< 5", "< 500"},
		{ownFile, "theorem small : (n : ℕ) → let m = n + 1; m < 5\nsmall n = x\n", "< 5", "< 500"},
		{ownFile, use, "std.a", "std.evil"},
		{ownFile, strings.Replace(use, "from std.a use g", "open std.a", 1), "std.a", "std.evil"},
	} {
		newer := strings.Replace(one.before, one.from, one.to, 1)

		got := defs.Diff(pkg(one.file, one.before), pkg(one.file, newer))
		if len(got.Changes) != 1 {
			t.Errorf("%q to %q: got %v", one.from, one.to, got)
		}
	}
}

func TestDiffPastTheDefinitionLimit(t *testing.T) {
	t.Parallel()

	var many strings.Builder
	for at := range defs.MaxDefs {
		fmt.Fprintf(&many, "abbrev pub a%d : ℕ\na%d = 0\n", at, at)
	}

	inside := func(lim string) *defs.Set { return pkg(loneFile, many.String()+"abbrev pub lim : ℕ\nlim = "+lim) }
	across := func(lim string) *defs.Set {
		return pkg(loneFile, many.String(), "b.antt", "abbrev pub lim : ℕ\nlim = "+lim)
	}

	for _, version := range []func(string) *defs.Set{inside, across} {
		before, after := version("1"), version("999")
		if got := defs.Diff(before, after); !got.Incomplete {
			t.Errorf("got %v", got)
		}
	}
}

func TestResolveNoWrongLink(t *testing.T) {
	t.Parallel()

	set := pkg(
		"specs/T.antt",
		"abbrev pub length : ℕ\nlength = 0\nabbrev pub new : ℕ\nnew = 0\nabbrev pub enc : ℕ\nenc = 0\n",
	)

	for _, one := range []struct{ source, contract string }{
		{"ghost { from native.List use length; open Rattle.hex.specs.T };", "length"},
		{"ghost { from Rattle.hex.specs.T use new };", "x ≡ Vec::new()"},
		{"ghost { use Rattle.hex.specs.T as m };\nfn f(m: Msg) {}", "m.enc"},
		{"/* ghost { from Rattle.hex.specs.T use enc }; */", "enc"},
		{"ghost { from Rattle.hex.specs.T use enc };", "x /* enc */"},
	} {
		if got := linked(set, one.contract, one.source); len(got) != 0 {
			t.Errorf("%q: got %q", one.source, got)
		}
	}
}

func TestDiffOpenStaysInItsModule(t *testing.T) {
	t.Parallel()

	version := func(x string) *defs.Set {
		return pkg("specs/T.antt", "abbrev pub x : ℕ\nx = "+x+"\n",
			"specs/U.antt", "mod A where\n  open Rattle.hex.specs.T\nabbrev pub p : ℕ\np = x\n")
	}

	if got := changed(defs.Diff(version("0"), version("1"))); !slices.Equal(got, []string{"T.x"}) {
		t.Errorf("got %q", got)
	}
}

func TestDiffThroughAliasInQuantifier(t *testing.T) {
	t.Parallel()

	version := func(kind string) *defs.Set {
		return pkg(
			"specs/Low.antt",
			"abbrev pub T : Type\nT = "+kind+"\n",
			ownFile,
			"use Rattle.hex.specs.Low as low\nabbrev pub p : Prop\np = ∀ x : low.T, x ≡ x\n",
		)
	}

	want := []string{"A.p", "Low.T"}

	got := changed(defs.Diff(version("ℕ"), version("Bool")))
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

func TestDiffPatternIsNoUse(t *testing.T) {
	t.Parallel()

	const f = "abbrev pub f : ℕ → ℕ\nf n = n\n"

	got := defs.Diff(pkg(ownFile, f), pkg(ownFile, f+"abbrev pub n : ℕ\nn = 0\n"))
	if len(got.Changes) != 0 || got.Incomplete {
		t.Errorf("got %v", got)
	}
}

// slowCases are packages that must end incomplete.
func slowCases() []map[string][]byte {
	var libs, deep, unknown, opens strings.Builder
	for at := range 10000 {
		fmt.Fprintf(&libs, "rattle_library(name = \"l%d\")\n", at)
	}

	for at := range 31 {
		fmt.Fprintf(&deep, "%smod m%d where\n", strings.Repeat(" ", at), at)
	}

	for at := range 40000 {
		fmt.Fprintf(&unknown, " u%d", at)
	}

	for at := range 2000 {
		fmt.Fprintf(&opens, "open o%d\n", at)
	}

	empty := map[string][]byte{buildFile: []byte(libs.String())}
	for at := range 200 {
		empty[fmt.Sprintf("e%d.antt", at)] = nil
	}

	long := unknown.String()
	cases := []map[string][]byte{
		empty,
		{loneFile: []byte(deep.String() + strings.Repeat(" ", 31) + "abbrev pub f : ℕ\n" +
			strings.Repeat(" ", 31) + "f =" + long + "\n")},
		{loneFile: []byte(opens.String() + "abbrev pub f : ℕ\nf =" + long + "\n")},
		{buildFile: []byte(strings.Repeat("a()\n", defs.MaxFileBytes/4))},
	}

	for at := range 40 {
		cases[3][fmt.Sprintf("d%d/BUILD", at)] = cases[3][buildFile]
	}

	return cases
}

func TestLimitsPerPackage(t *testing.T) {
	t.Parallel()

	folders := map[string][]byte{}
	for at := range 4000 {
		folders[fmt.Sprintf("b%d/BUILD", at)] = nil
		folders[fmt.Sprintf("%s%d.antt", strings.Repeat("a/", 100), at)] = nil
	}

	cases := slowCases()
	for index, files := range append(cases, folders) {
		quick(t, func() {
			set := defs.Read(files)
			report := defs.Diff(set, set)

			if index < len(cases) && !report.Incomplete {
				t.Errorf("case %d is not incomplete", index)
			}
		})
	}
}

func TestResolveManyOpens(t *testing.T) {
	t.Parallel()

	var opens, names strings.Builder
	for at := range 1999 {
		fmt.Fprintf(&opens, "open o%d;", at)
	}

	for at := range 9000 {
		fmt.Fprintf(&names, " u%d", at)
	}

	set := pkg()
	contracts := slices.Repeat([]string{names.String()}, 200)

	quick(t, func() {
		set.Resolve("src/a.rt", "ghost {"+opens.String()+"};", contracts...)

		if !defs.Diff(set, set).Incomplete {
			t.Error("is not incomplete")
		}
	})
}
