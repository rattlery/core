package claims_test

import (
	"slices"
	"testing"

	"github.com/rattlery/core/claims"
)

func TestSourcePropertiesCountOnlyWhatIsCompiled(t *testing.T) {
	t.Parallel()

	bad := func(name string) string { return "pub fn " + name + "() -> u8 ensures { ⊥ } { 1 }\n" }
	dir := writeTree(t, map[string]string{
		libFile: "#[cfg_attr(feature = \"compat\", path = \"other.rs\")]\n" +
			"mod featured;\nmod io;\nmod outer {\n    mod deep;\n}\n/* /* */\n" + bad(
			"nested",
		) + "*/\n" +
			"#[cfg(nope)]\n" + bad(
			"gated",
		) + "#[cfg(nope)]\nmod hidden;\n" +
			"#[cfg_attr(feature = \"compat\", path = \"compat.rs\")]\nmod kept;\n" +
			"#[cfg_attr(not(feature = \"compat\"), path = \"compat.rs\")]\nmod moved;\n" +
			"#[cfg_attr(feature = \"compat\", inline)]\n#[path = \"compat.rs\"]\nmod pathed;\n" +
			"macro_rules! never {\n    () => { " + bad(
			"template",
		) + " };\n}\n" +
			"swallow! {\n" + bad(
			"swallowed",
		) + "}\n" + bad(
			"after",
		),
		"src/io.rt": "pub fn ok(x: u8) -> u8 requires { x < 9 } ensures { ⊤ } { x }\n" + bad(
			"next",
		),
		"src/outer/deep.rt": bad("deep"),
		"src/hidden.rt":     bad("hidden"),
		"src/featured.rt":   bad("featured"),
		"src/kept.rt":       bad("kept"),
		"src/moved.rt":      bad("moved"),
		"src/pathed.rt":     bad("pathed"),
		"src/compat.rs":     bad("compat"),
		"src/unused.rt":     bad("dead"),
		"lemmas/X.antt":     "{-\n{- -}\npub falsity : ⊥\n-}\npub real : ⊤ -- note\n",
	})

	props := claims.SourceProperties(dir, "demo", nil, nil)
	got := make([]string, 0, len(props))

	for _, prop := range props {
		got = append(got, prop.Name)
	}

	slices.Sort(got)

	want := []string{"after", "deep", "featured", "kept", "next", "ok", "real"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
