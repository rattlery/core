package claims_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
)

const libFile = "src/lib.rt"

const contractSample = `#![dialect(Rust)]

// ensures { fake } in a comment
#[total]
pub fn max(x: u8, y: u8) -> u8
    requires { x < 200 }
    ensures { result ≡ specs.larger x y }
{
    if x < y { y } else { x } // "}" in a comment
}

pub fn push(&mut self, value: T)
    ensures grew { length self.new ≡ length self.old + 1 }
    ensures last { last self.new ≡ value }
    ghost limit: { ℕ }
{
    let s = "{ ensures { nope } }";
}

pub fn plain(x: u8) -> u8 { x }
`

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()

	dir := t.TempDir()

	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))

		err := os.MkdirAll(filepath.Dir(full), 0o750)
		if err != nil {
			t.Fatal(err)
		}

		err = os.WriteFile(full, []byte(body), 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}

	return dir
}

func TestSourceProperties(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		libFile:                     "mod text;\n" + contractSample,
		"src/text/mod.rt":           "pub fn f() -> u8 ensures { result ≡ 1 } { 1 }",
		"lemmas/Round.antt":         "pub round-trip {𝓁} : ∀ x. decode (encode x) ≡ x\n  → ⊤\n\npub other : ⊤\n",
		"lemmas/ForTests.antt":      "pub only-tests : ⊤\n",
		"lemmas/ForTests/Deep.antt": "pub deeper : ⊤\n",
		"proofs/Ignored.rt":         "fn g() ensures { ⊥ } {}",
	})

	got := claims.SourceProperties(dir, "demo", []string{"Prim.Axiom.lem"}, nil)

	want := map[string][3]string{
		"max total": {"demo::max", "#[total]\nrequires { x < 200 }", "assumes Prim.Axiom.lem"},
		"max": {
			"demo::max",
			"requires { x < 200 }\nensures { result ≡ specs.larger x y }",
			"",
		},
		"push.grew": {
			"demo::push",
			"ghost limit: { ℕ }\nensures { length self.new ≡ length self.old + 1 }",
			"",
		},
		"push.last":  {"demo::push", "ghost limit: { ℕ }\nensures { last self.new ≡ value }", ""},
		"f":          {"demo::text::f", "ensures { result ≡ 1 }", ""},
		"round-trip": {"demo::lemmas::Round::round-trip", "∀ x. decode (encode x) ≡ x → ⊤", ""},
		"other":      {"demo::lemmas::Round::other", "⊤", ""},
	}

	if len(got) != len(want) {
		t.Fatalf("got %d properties: %+v", len(got), got)
	}

	for _, prop := range got {
		exp, ok := want[prop.Name]
		if !ok {
			t.Errorf("unexpected property %q", prop.Name)

			continue
		}

		if prop.Covers != exp[0] || prop.Statement != exp[1] || prop.Status != stateProved {
			t.Errorf("%q = %+v", prop.Name, prop)
		}

		if prop.Name == "max total" && prop.Scope != exp[2] {
			t.Errorf("scope = %q", prop.Scope)
		}
	}
}

func TestSourcePropertiesUnprovedModule(t *testing.T) {
	t.Parallel()

	dir := writeTree(
		t,
		map[string]string{
			libFile: "mod io;\n",
			ioFile:  "pub fn f() -> u8 ensures { result ≡ 1 } { 1 }",
		},
	)

	got := claims.SourceProperties(dir, "demo", nil, []string{"io"})
	if len(got) != 1 || got[0].Status != stateAssumed {
		t.Errorf("got %+v", got)
	}
}

func TestNamesThatAModuleCannotTellApart(t *testing.T) {
	t.Parallel()

	contract := func(name, result string) string {
		return "pub fn " + name + "() -> u8 ensures { result ≡ " + result + " } { " + result + " }\n"
	}
	long := strings.Repeat("x", 210)
	dir := writeTree(t, map[string]string{
		libFile: "mod c;\n",
		"src/c.rt": "impl A { " + contract("new", "1") + "}\n" +
			"impl B { " + contract("new", "2") + "}\n" +
			contract(long+"a", "3") + contract(long+"b", "4"),
	})

	got := claims.SourceProperties(dir, "demo", nil, nil)

	names := make([]string, 0, len(got))
	for _, prop := range got {
		names = append(names, prop.Name)
	}

	cut := "demo::c::" + strings.Repeat("x", 188) + "..."
	second := "demo::c::" + strings.Repeat("x", 186) + "....2"

	want := []string{"demo::c::new", "demo::c::new.2", cut, second}
	if !slices.Equal(names, want) {
		t.Errorf("names = %q", names)
	}
}

func TestSourcePropertiesSharedNames(t *testing.T) {
	t.Parallel()

	const contract = "#[total]\n#[total]\npub fn f() -> u8 ensures { result ≡ 1 } { 1 }\n"

	dir := writeTree(t, map[string]string{
		libFile: "mod a;\nmod b;\npub fn g() -> u8 ensures { result ≡ 2 } { 2 }\n",
		fileA:   contract,
		fileB:   contract,
	})

	got := claims.SourceProperties(dir, "demo", nil, nil)

	names := make([]string, 0, len(got))
	for _, prop := range got {
		names = append(names, prop.Name)
	}

	want := []string{"demo::a::f total", "demo::a::f", "demo::b::f total", "demo::b::f", "g"}

	slices.Sort(names)
	slices.Sort(want)

	if !slices.Equal(names, want) {
		t.Errorf("names = %q", names)
	}
}
