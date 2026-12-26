package defs_test

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/defs"
)

const (
	stdA = "std.a"
	evil = "std.evil"
	useP = "A.p"
	both = "m ≡ b"
	plus = "◌+◌ : ℕ → ℕ → ℕ\nzero + n = n\nsuc m + n = suc (m + n)\n"
	join = "pub ◌++◌ : {A : Type 0} → List A → List A → List A\n[] ++ ys = ys\n"
	user = "pub p : ℕ → ℕ\np k = k + k\n"
)

// TestDiffIsNeverSilent changes one thing in ordinary AnTT. The users must be listed, or the
// report must say that it is incomplete.
func TestDiffIsNeverSilent(t *testing.T) {
	t.Parallel()

	const (
		importer = "\npub p : ℕ → ℕ\np n = g n\n"
		kinds    = "pub data B : Type 0 where\n  a b : B\n\npub p : B\np = f B.b\n"
	)

	for _, one := range []struct{ text, from, to, want string }{
		{join, "= ys", "= []", ""},
		{plus + user, "zero + n = n", "zero + n = zero", "p"},
		{"infixl 6 ◌+◌\n" + plus + user, "infixl 6", "infixl 8", ""},
		{"pub ◌≤?◌ : ℕ → ℕ → Bool\nm ≤? n = true\n\npub p : Bool\np = 1 ≤? 2\n", "true", "false", "p"},
		{"use std.a.{g}\n" + importer, stdA, evil, ""},
		{"use std.a.g\n" + importer, stdA, evil, "p"},
		{"from std.a use *\n" + importer, stdA, evil, "p"},
		{"instance pub zed : Default ℕ\nzed = 0\n\npub p : ℕ\np = default\n", "= 0", "= 1", ""},
		{"axiom pub a1 : ℕ\n\npub p : Prop\np = a1\n", "ℕ", "Bool", "p"},
		{"module (n : ℕ)\n\npub p : ℕ\np = n\n", "ℕ", "Bool", "p"},
		{kinds, "a b :", "a b c :", "p"},
		{"pub lim : ℕ\nlim = 1\n\npub p : ℕ\np = lim + sum (λ lim. lim) xs\n", "= 1", "= 2", "p"},
		{"mod _ (n : ℕ) where\n  pub p : ℕ\n  p = n\n", "ℕ)", "Bool)", "p"},
		{"pub ruleset auto = (one, two)\n\npub p : ℕ\np = by auto\n", "two", "three", "p"},
		{"pub p : ℕ → ℕ\np = ?\n", "?", "_", "p"},
	} {
		if !strings.Contains(one.text, one.from) {
			t.Fatalf("%q is not in %q", one.from, one.text)
		}

		report := defs.Diff(
			pkg(ownFile, one.text), pkg(ownFile, strings.Replace(one.text, one.from, one.to, 1)),
		)

		if one.want == "" && len(report.Incomplete) == 0 ||
			one.want != "" && !slices.Contains(changed(report), "A."+one.want) {
			t.Errorf("%q to %q in %q: got %v", one.from, one.to, one.text, report)
		}
	}
}

func TestDiffThroughReExports(t *testing.T) {
	t.Parallel()

	const enc = "pub enc : ℕ\nenc = 0\n"

	version := func(kept string) *defs.Set {
		return pkg("specs/U.antt", enc, "specs/V.antt", enc,
			"specs/T.antt", "pub from Rattle.hex.specs."+kept+" use enc\n",
			ownFile, "from Rattle.hex.specs.T use enc\n\npub p : ℕ\np = enc\n")
	}

	if got := changed(defs.Diff(version("U"), version("V"))); !slices.Contains(got, useP) {
		t.Errorf("got %q", got)
	}
}

func TestDiffThroughTypedLambda(t *testing.T) {
	t.Parallel()

	version := func(kind string) *defs.Set {
		return pkg(
			"specs/Low.antt",
			"pub T : Type 0\nT = "+kind+"\n",
			ownFile,
			"use Rattle.hex.specs.Low as low\n\npub p : low.T → low.T\np = λ (x : low.T). x\n",
		)
	}

	got := changed(defs.Diff(version("ℕ"), version("Bool")))
	if !slices.Equal(got, []string{useP, "Low.T"}) {
		t.Errorf("got %q", got)
	}
}

func TestDiffThroughRust(t *testing.T) {
	t.Parallel()

	version := func(field string) *defs.Set {
		return pkg(
			"src/lib.rt",
			"pub struct Table { size: "+field+" }\n",
			ownFile,
			"use Rattle.hex.types.Table as Table\n\npub p : Table → ℕ\np t = 0\n\npub q : ℕ\nq = 0\n",
		)
	}

	got := changed(defs.Diff(version("u8"), version("u16")))
	if !slices.Equal(got, []string{useP}) {
		t.Errorf("got %q", got)
	}
}

func TestDiffRemoved(t *testing.T) {
	t.Parallel()

	const kept = "pub f : ℕ\nf = 0\n"

	got := defs.Diff(pkg(ownFile, kept+"\npub enc : ℕ\nenc = 0\n"), pkg(ownFile, kept))
	if !slices.Equal(got.Removed, []string{"Rattle.hex.specs.A.enc"}) || len(got.Changes) != 0 {
		t.Errorf("got %v", got)
	}
}

// TestDiffNewFile adds a file that nothing uses, with imports of its own.
func TestDiffNewFile(t *testing.T) {
	t.Parallel()

	const f = "from std.Nat use ℕ\n\npub f : ℕ\nf = 0\n"

	added := "from std.Nat use ℕ, max\npub from std.Auto use auto\naxiom pub a1 : ℕ\n"

	got := defs.Diff(pkg(ownFile, f), pkg(ownFile, f, "specs/B.antt", added))
	if len(got.Changes)+len(got.Removed)+len(got.Incomplete) != 0 {
		t.Errorf("got %v", got)
	}
}

func TestDiffSaysWhy(t *testing.T) {
	t.Parallel()

	got := defs.Diff(pkg(ownFile, "infixl 6 ◌+◌\n"), pkg(ownFile, "infixl 8 ◌+◌\n")).Incomplete
	want := []string{
		"specs/A.antt:1 is not understood: infixl 6 ◌+◌",
		"specs/A.antt:1 is not understood: infixl 8 ◌+◌",
	}

	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

func TestResolveLinksNoOtherShape(t *testing.T) {
	t.Parallel()

	const imports = "ghost { from Rattle.hex.specs.A use *; from Rattle.hex.specs.A use x };"

	for _, one := range []struct{ text, name string }{
		{plus, "zero"},
		{strings.Replace(join, "[] ++ ys = ys", "xs ++ ys = ys", 1), "xs"},
		{"enc : ℕ\nenc = 1\n", "enc"},
		{"pub hole : ℕ → ℕ\nhole = ?\nother 0 = 1\n", "hole"},
		{"pub bare : ℕ → ℕ\n", "bare"},
		{"axiom pub a1 : ℕ\n", "a1"},
		{"instance pub zed : ℕ\nzed = 0\n", "zed"},
		{"module (n : ℕ)\n\npub f : ℕ\nf = n\n", "f"},
		{"mod Inner where\n  pub f : ℕ\n  f = 0\n", "Inner.f"},
		{"pub record R : Type 0 where\n  size : ℕ\n", "R.size"},
		{"pub f : ℕ\nf = 0\n\npub f : ℕ\nf = 1\n", "f"},
		{"from std.M use syntax ⟦◌⟧\n\npub f : ℕ\nf = 0\n", "f"},
		{"from Rattle.hex.specs.B use g\n", "g"},
	} {
		set := pkg(ownFile, one.text, "specs/B.antt", "pub g : ℕ\ng = 0\n")

		for _, prefix := range []string{"specs.A.", "a."} {
			got := linked(set, "x ≡ "+prefix+one.name, "ghost { use Rattle.hex.specs.A as a };")
			if len(got) != 0 {
				t.Errorf("%q in %q: got %q", one.name, one.text, got)
			}
		}

		source := strings.ReplaceAll(imports, "use x", "use "+one.name)
		if got := linked(set, one.name, source); len(got) != 0 {
			t.Errorf("%q in %q: got %q", one.name, one.text, got)
		}
	}
}

func TestResolveGlobBesideUnread(t *testing.T) {
	t.Parallel()

	const low = "pub f : ℕ\nf = 0\n"

	for text, want := range map[string]int{
		"pub from Rattle.hex.specs.Low use *\n":                     1,
		"pub from Rattle.hex.specs.Low use *\naxiom pub f : ℕ\n":    0,
		"pub from Rattle.hex.specs.Low use *\nf : ℕ\nf = 1\n":       0,
		"pub from Rattle.hex.specs.Low use *\npub from B use *\n":   0,
		"pub from Rattle.hex.specs.Low use *\nuse std.{f, g}\n":     0,
		"pub from Rattle.hex.specs.Low use *\nfrom std.a use f\n":   0,
		"from Rattle.hex.specs.Low use *\n":                         0,
		"pub use Rattle.hex.specs.Low.f\npub use Rattle.std.x as f": 0,
	} {
		set := pkg("specs/Low.antt", low, ownFile, text, "specs/A/B.antt", "pub f : ℕ\nf = 2\n")
		if got := linked(set, "specs.A.f"); len(got) != want {
			t.Errorf("%q: got %q", text, got)
		}
	}
}

func TestResolveBoundNames(t *testing.T) {
	t.Parallel()

	const names = "result N m b k v"

	var text strings.Builder
	for name := range strings.FieldsSeq(names) {
		fmt.Fprintf(&text, "pub %s : ℕ\n%s = 0\n\n", name, name)
	}

	set := pkg(ownFile, text.String())
	imports := "ghost { from Rattle.hex.specs.A use " + strings.Join(
		strings.Fields(names),
		", ",
	) + " };\n"

	for _, one := range []struct{ source, contract string }{
		{"", "result ≡ 1"},
		{"fn f<const N: usize>(a: [u8; N]) {}", "N ≡ 1"},
		{"fn f(a: [u8; 4], (m, b): (u8, u8)) {}", both},
		{"fn f(P { m, b }: P) {}", both},
		{"fn f() { let (m, b) = g(); }", both},
		{"fn f() { a | g(|m, b| m); }", both},
		{"fn f() { match a { Some((m, b)) => {} } }", both},
		{"fn f() { for (m, b) in g() {} }", both},
		{"impl<N> S<N> { fn f() {} }", "N ≡ 1"},
		{"struct S { ghost k: Nat }", "k ≡ 1"},
		{"", "(m : ℕ) → m ≡ 1"},
		{"", "(λ m b. m + b) 1 2"},
		{"", "match x (| Some v ↦ v)"},
		{"", "let k = 1; k ≡ 1"},
	} {
		if got := linked(set, one.contract, imports+one.source); len(got) != 0 {
			t.Errorf("%q with %q: got %q", one.contract, one.source, got)
		}
	}

	if got := linked(set, both, imports); len(got) != 2 {
		t.Errorf("got %q", got)
	}
}

//nolint:paralleltest // it counts what the whole process allocates
func TestDiffManyOpensAndNames(t *testing.T) {
	version := func(last string) *defs.Set {
		var text strings.Builder
		for at := range 2000 {
			fmt.Fprintf(&text, "open o%d\n", at)
		}

		for at := range 20000 {
			fmt.Fprintf(&text, "d%d = %sa\n", at, strings.Repeat("a.", 16))
		}

		return pkg(ownFile, text.String()+last)
	}

	var before, after runtime.MemStats

	runtime.ReadMemStats(&before)
	quick(t, func() { defs.Diff(version(""), version("open last\n")) })
	runtime.ReadMemStats(&after)

	if spent := after.TotalAlloc - before.TotalAlloc; spent > 400<<20 {
		t.Errorf("allocated %d MB", spent>>20)
	}
}
