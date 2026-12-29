package claims_test

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rattlery/core/claims"
)

func TestMoved(t *testing.T) {
	t.Parallel()

	const (
		crate  = "hex"
		method = crate + "::Fnv::new"
		impled = crate + "::<a::Fnv>::new"
		flat   = crate + "::encode"
		deep   = crate + "::all::encode"
	)

	other := []string{"hex::kept"}

	for name, one := range map[string]struct {
		want          map[string]string
		before, after []string
	}{
		"module added":   {map[string]string{flat: deep}, []string{crate, flat, flat}, []string{crate, deep}},
		"module removed": {map[string]string{deep: flat}, []string{deep}, []string{flat}},
		"module between": {
			map[string]string{method: "hex::all::Fnv::new"},
			[]string{method},
			[]string{"hex::all::Fnv::new"},
		},
		"old path stays":   {nil, []string{flat}, []string{flat, deep}},
		"target was there": {nil, []string{flat, deep}, []string{deep}},
		"two targets":      {nil, []string{flat}, []string{deep, "hex::b::encode"}},
		"two sources": {
			nil, []string{"hex::a::encode", "hex::b::encode"}, []string{"hex::a::b::encode"},
		},
		"other crate":             {nil, []string{flat}, []string{"oct::all::encode"}},
		"other last name":         {nil, []string{flat}, []string{"hex::encode::decode"}},
		"segments out of turn":    {nil, []string{"hex::a::b::f"}, []string{"hex::b::a::c::f"}},
		"no crate":                {nil, []string{""}, []string{deep}},
		"free function to method": {nil, []string{"hex::new"}, []string{method}},
		"method of another type":  {nil, []string{"c::List::len"}, []string{"c::len"}},
		"impl form changed": {
			nil, []string{"hex::<Fnv>::new"}, []string{impled},
		},
		"module before an impl form": {
			map[string]string{impled: "hex::all::<a::Fnv>::new"},
			[]string{impled},
			[]string{"hex::all::<a::Fnv>::new"},
		},
	} {
		got := claims.Moved(one.before, one.after, other)
		if !maps.Equal(got, one.want) {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestMovedNeedsTheDeclaredFunctions(t *testing.T) {
	t.Parallel()

	const old, twin = "hex::encode", "hex::twin::encode"

	before, after := []string{old}, []string{twin}

	for name, declared := range map[string][]string{
		"no list":                       nil,
		"old path still has a function": {old, twin},
	} {
		if got := claims.Moved(before, after, declared); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestMovedCountsATargetWithoutAClaim(t *testing.T) {
	t.Parallel()

	const old, plain, twin = "hex::encode", "hex::a::encode", "hex::twin::encode"

	declared := []string{plain, twin}

	for name, after := range map[string][]string{
		"another takes the claim":  {twin},
		"the only target has none": {"hex::other"},
	} {
		list := declared
		if name == "the only target has none" {
			list = []string{plain}
		}

		if got := claims.Moved([]string{old}, after, list); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestFunctionsThatCannotAllBeSeen(t *testing.T) {
	t.Parallel()

	read := func(text string) []string {
		dir := t.TempDir()

		err := os.MkdirAll(filepath.Join(dir, "src"), 0o750)
		if err == nil {
			err = os.WriteFile(filepath.Join(dir, "src", "lib.rs"), []byte(text), 0o600)
		}

		if err != nil {
			t.Fatal(err)
		}

		return claims.Functions(dir, "hex")
	}

	for _, text := range []string{
		"fn f() {}\nmacro_rules! m { () => { pub fn encode() {} }; }\nm!();\n",
		"fn f() {}\ncfg_if! { if #[cfg(a)] { pub fn encode() {} } }\n",
		"fn f() {}\ninclude!(\"other.rs\");\n",
		"fn f() {}\nuse core::include as bring;\n",
	} {
		if got := read(text); got != nil {
			t.Errorf("%q gave %v", text, got)
		}
	}

	got := read("mod all;\nfn f() { assert!(true); }\n// include!(x) macro_rules! fn\n" +
		"pub use all::encode;\npub use all::{decode as read, self, other::digit};\npub use all::*;\n")
	want := []string{"hex::digit", "hex::encode", "hex::f", "hex::read"}

	if !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

func TestMovedCapsItsWork(t *testing.T) {
	t.Parallel()

	before, after := make([]string, 0, 40*256), make([]string, 0, 40*256)
	long := strings.Repeat("::m", 160)

	for name := range 40 {
		for place := range 256 {
			before = append(before, fmt.Sprintf("c::a%d%s::f%d", place, long, name))
			after = append(after, fmt.Sprintf("c::a%d%s::x::f%d", place, long, name))
		}
	}

	start := time.Now()

	if got := claims.Moved(before, after, after); len(got) != 0 {
		t.Errorf("over the cap for one name: %d moves", len(got))
	}

	if took := time.Since(start); took > 30*time.Second {
		t.Errorf("took %v", took)
	}

	before, after = before[:0], after[:0]

	for name := range 1000 {
		for place := range 10 {
			before = append(before, fmt.Sprintf("c::a%d::f%d", place, name))
			after = append(after, fmt.Sprintf("c::a%d::x::f%d", place, name))
		}
	}

	if got := claims.Moved(before, after, after); len(got) != 0 {
		t.Errorf("over the total cap: %d moves", len(got))
	}
}

func TestFunctions(t *testing.T) {
	t.Parallel()

	const root = "src/lib.rs"

	dir := t.TempDir()

	for name, text := range map[string]string{
		root: "mod all;\nimpl Fnv { pub fn new() -> Self { Fnv } }\n" +
			"#[cfg(feature = \"x\")]\npub fn gated() {}\n",
		"src/all.rs":      "pub fn encode() {}\n",
		"lemmas/Sum.antt": "pub lemma total (n : Nat) : n = n := by\n",
	} {
		full := filepath.Join(dir, filepath.FromSlash(name))

		err := os.MkdirAll(filepath.Dir(full), 0o750)
		if err == nil {
			err = os.WriteFile(full, []byte(text), 0o600)
		}

		if err != nil {
			t.Fatal(err)
		}
	}

	got := claims.Functions(dir, "hex")
	for _, want := range []string{"hex::new", "hex::gated", "hex::all::encode"} {
		if !slices.Contains(got, want) {
			t.Errorf("%s is not in %v", want, got)
		}
	}

	err := os.WriteFile(filepath.Join(dir, "src", "bad.rs"), []byte("fn f() {} /* open"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	if got := claims.Functions(dir, "hex"); got != nil {
		t.Errorf("a file read in part gave %v", got)
	}
}
