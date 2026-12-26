package defs_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/defs"
)

const lib = `pub mod Twin

pub from Twin use *
`

const twin = `-- What the code means.
from native.List use length

mod Frame where
  pub record Head : Type 0 where
    pub size : ℕ

  pub head-nil : (h : Head) → h ≡ h
  unfolding byte
  head-nil h = refl

  pub width : ℕ → ℕ
  unfolding byte
  width n = n

abbrev pub byte : ℕ → Bool
byte n = n < 256

abbrev pub encode : Bool → List ℕ → ℕ
encode flag [] = 0
encode flag (x ∷ rest) = cond (byte x) (encode flag rest) 1

pub data Sorted : List ℕ → Type 0 where
  nil : Sorted []

pub encode-nil : (flag : Bool) → encode flag [] ≡ 0
encode-nil flag = refl
`

func files(twinText string) map[string][]byte {
	return map[string][]byte{
		"BUILD.bazel":    []byte(hexBuild),
		"specs/Lib.antt": []byte(lib),
		twinFile:         []byte(twinText),
	}
}

func TestRead(t *testing.T) {
	t.Parallel()

	texts := map[string]string{
		"Frame.head-nil": "  pub head-nil : (h : Head) → h ≡ h\n  unfolding byte\n  head-nil h = refl",
		"Frame.width":    "  pub width : ℕ → ℕ\n  unfolding byte\n  width n = n",
		"byte":           "abbrev pub byte : ℕ → Bool\nbyte n = n < 256",
		"encode-nil":     "pub encode-nil : (flag : Bool) → encode flag [] ≡ 0\nencode-nil flag = refl",
	}
	read := defs.Read(files(twin)).Defs()
	got := make([]string, 0, len(read))

	for _, one := range read {
		got = append(got, one.Kind+" "+one.Name)
		short := strings.TrimPrefix(one.Name, "Rattle.hex.specs.Twin.")

		if want, ok := texts[short]; ok && one.Text != want {
			t.Errorf("got %q", one.Text)
		}

		if short == "byte" && (one.First != 16 || one.Last != 17) {
			t.Errorf("got lines %d to %d", one.First, one.Last)
		}
	}

	want := []string{
		"structure Rattle.hex.specs.Twin.Frame.Head",
		"def Rattle.hex.specs.Twin.Frame.head-nil",
		"def Rattle.hex.specs.Twin.Frame.width",
		"abbrev Rattle.hex.specs.Twin.byte",
		"abbrev Rattle.hex.specs.Twin.encode",
		"inductive Rattle.hex.specs.Twin.Sorted",
		"def Rattle.hex.specs.Twin.encode-nil",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

func TestResolve(t *testing.T) {
	t.Parallel()

	source := "// ghost { use Rattle.hex.specs as no };\n" +
		"ghost { use Rattle.hex.specs.Twin as twin };\nghost { from Rattle.hex.specs.Twin use Sorted };"
	contract := "result ≡ twin.encode false data.now × specs.byte x × Sorted result × " +
		"specs.missing × other.byte × (λ byte. byte) × twin.Frame.Head"

	refs := defs.Read(files(twin)).Resolve("src/lib.rt", source, contract)[0]
	got := make([]string, 0, len(refs))

	for _, ref := range refs {
		got = append(got, ref.Text+"="+strings.TrimPrefix(ref.Def.Name, "Rattle.hex.specs.Twin."))
	}

	want := []string{
		"Sorted=Sorted",
		"specs.byte=byte",
		"twin.Frame.Head=Frame.Head",
		"twin.encode=encode",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

func TestResolveBinaryLemmas(t *testing.T) {
	t.Parallel()

	set := defs.Read(map[string][]byte{
		buildFile:          []byte(`rattle_binary(name = "cli")`),
		"lemmas/Heap.antt": []byte("abbrev pub top : ℕ\ntop = 0\n"),
	})
	source := "ghost { use Rattle.cli.specs.Lemmas.Heap as heap };"

	got := set.Resolve("src/main.rt", source, "heap.top")[0]
	if len(got) != 1 || got[0].Def.Name != "Rattle.cli.specs.Lemmas.Heap.top" {
		t.Errorf("got %v", got)
	}
}

func TestDiff(t *testing.T) {
	t.Parallel()

	spaced := strings.Replace(twin, "byte n = n < 256", "byte n  =  n < 256 -- one byte", 1)

	if got := defs.Diff(defs.Read(files(twin)), defs.Read(files(spaced))).Changes; len(got) != 0 {
		t.Errorf("got %v", got)
	}

	looser := strings.Replace(twin, "n < 256", "n < 512", 1)
	got := defs.Diff(defs.Read(files(twin)), defs.Read(files(looser))).Changes
	name := func(short string) string { return "Rattle.hex.specs.Twin." + short }
	want := []defs.Change{
		{Name: name("Frame.head-nil"), Through: name("byte"), Uses: false},
		{Name: name("Frame.width"), Through: name("byte"), Uses: false},
		{Name: name("byte"), Through: "", Uses: false},
		{Name: name("encode"), Through: name("byte"), Uses: false},
		{Name: name("encode-nil"), Through: name("encode"), Uses: false},
	}

	if !slices.Equal(got, want) {
		t.Errorf("got %v", got)
	}
}

func TestReadHostileInput(t *testing.T) {
	t.Parallel()

	set := defs.Read(map[string][]byte{
		loneFile: []byte(strings.Repeat("x", defs.MaxFileBytes+1)),
		"b.antt": {0},
		"c.antt": []byte(strings.Repeat("mod a where\n ", 10000) + strings.Repeat("(", 10000)),
		"d.antt": []byte("{- \"«\nabbrev\n:\n=\nmod\nfrom a use\nopen\nuse\n"),
	})

	if len(set.Skipped) != 2 {
		t.Errorf("got %q", set.Skipped)
	}

	defs.Diff(set, set)
}
