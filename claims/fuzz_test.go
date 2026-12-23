package claims_test

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/internal/bounds"
)

const (
	grownSource = 1 << 16
	fuzzHash    = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

// without removes every mark, also the ones that removing another puts together.
func without(text string, marks ...string) string {
	for _, mark := range marks {
		for strings.Contains(text, mark) {
			text = strings.ReplaceAll(text, mark, "")
		}
	}

	return text
}

func FuzzAntt(f *testing.F) {
	f.Add("pub x : ⊤\nx = tt--{-\n-}\n{ b'}' «}» \"}\" {- {- -} } -} }")
	f.Add("{ a { b'\\'' } ⦃x⦄ .b' } \"\\\n")
	f.Add("{{{{ -- }\n}} b'x'» {-")

	f.Fuzz(func(t *testing.T, text string) {
		long := "{" + bounds.Grown(text, grownSource)

		var mask string

		var end int

		bounds.Check(t, len(long), func() {
			mask, end = claims.MaskedAntt(long), claims.AnttGroupEnd(long, 0)
		})

		checkMask(t, long, mask)

		if end != -1 &&
			(end < 2 || long[end-1] != '}' || claims.AnttGroupEnd(long[:end], 0) != end) {
			t.Fatalf("the group of %q ends at %d", text, end)
		}
	})
}

func checkMask(t *testing.T, text, mask string) {
	t.Helper()

	if len(mask) != len(text) || utf8.ValidString(text) && !utf8.ValidString(mask) {
		t.Fatalf("masking %.200q gave %.200q", text, mask)
	}

	for pos := range len(mask) {
		kept := mask[pos] == text[pos] || mask[pos] == ' ' || mask[pos] == '_'
		if !kept || text[pos] == '\n' && mask[pos] != '\n' {
			t.Fatalf("byte %d of %.200q became %q", pos, text, mask[pos])
		}
	}
}

func FuzzReading(f *testing.F) {
	f.Add(contractSample, "pub x : ⊤\nx = tt\n")
	f.Add("fn f() requires* { a } ensures { b } { }\n", "pub f {-}: -} : A\n  → B\n")
	f.Add("#![total]\n#[partial]\nfn boom() {}\n", "x = b'\"'\n")
	f.Add("trait T { fn f() ensures { ⊤ }; }", "pub «a b» : ℕ")

	f.Fuzz(func(t *testing.T, code, lemmas string) {
		code, lemmas = bounds.Grown(code, grownSource), bounds.Grown(lemmas, grownSource)
		dir := writeTree(t, map[string]string{libFile: code, lemmaFile: lemmas})

		var props []claims.Property

		bounds.Check(t, len(code)+len(lemmas), func() {
			props = claims.SourceProperties(dir, "demo", nil, nil)
		})

		for i := range props {
			bounds.RoundTrip(t, props[i])
		}
	})
}

func FuzzHidden(f *testing.F) {
	f.Add("fn g() ensures { ⊤ } {}")
	f.Add("/* \" ' b'\"' r#\" -- {- } } \\")
	f.Add("\n-}\npub y : ⊤\n{-")

	f.Fuzz(func(t *testing.T, inner string) {
		const bait = "fn zz() ensures { ⊤ } {} "

		line := without(inner, "\n", "\r")
		code := "/* " + bait + without(inner, "/*", "*/") + " */\n" +
			"// " + bait + line + "\n" +
			"const S: &str = r###\"" + bait + without(inner, "\"###") + "\"###;\n" + oneFunc
		lemmas := "{- pub zz : ⊤\n" + without(inner, "{-", "-}") + "\n-}\n" +
			"-- pub zz : ⊤ " + line + "\n"

		got := shown(claims.SourceProperties(
			writeTree(t, map[string]string{libFile: code, lemmaFile: lemmas}), "demo", nil, nil,
		))
		if !slices.Equal(got, []string{oneClaim}) {
			t.Fatalf("%q gave %q", inner, got)
		}
	})
}

const leak = "zzleak"

func noLeak(t *testing.T, files map[string]string) {
	t.Helper()

	for _, claim := range shown(claims.SourceProperties(writeTree(t, files), "demo", nil, nil)) {
		if strings.Contains(claim, leak) {
			t.Fatalf("%q gave the claim %q", files, claim)
		}
	}
}

func FuzzHiddenInLemma(f *testing.F) {
	f.Add("∀ a, a ≡ 0")
	f.Add("\" ' b'\"' « { }")

	f.Fuzz(func(t *testing.T, inner string) {
		block := "{-\n  " + leak + " " + without(inner, "{-", "-}") + "\n  -}"
		line := "-- " + leak + " " + without(inner, "\n", "\r")

		for _, lemma := range []string{
			"pub x :\n" + block + "\n  ⊤\nx = tt\n",
			"pub x : A\n  " + line + "\n  → B\nx = tt\n",
			"pub x : " + line + "\n  ⊤\nx = tt\n",
		} {
			noLeak(t, map[string]string{lemmaFile: lemma})
		}
	})
}

func FuzzHiddenInAttribute(f *testing.F) {
	f.Add("}))]")
	f.Add("\"] ) } {-")

	f.Fuzz(func(t *testing.T, inner string) {
		claim := "fn " + leak + "() ensures { ⊤ } { }"
		line := without(inner, "\n", "\r")

		for _, code := range []string{
			"#[error(prove! { -- }))] " + line + "\n" + claim + "\n })] struct S;\n",
			"#[doc = r###\"" + without(inner, "\"###") + claim + "\"###] struct S;\n",
		} {
			noLeak(t, map[string]string{libFile: code})
		}
	})
}

func FuzzBuildFiles(f *testing.F) {
	f.Add(demoBuild, "module(name = \"demo\")\n")
	f.Add("X = [\"a\"]\nX = X + X\nrattle_library(name = \"b\", deps = X)", "local_path_override(")
	f.Add("A = \"\"\"\n\"\"\" + 'x\\", "bazel_dep(name = \"x\") # )")
	f.Add("rattle_library(name = \"x\", proved = False, unproved_modules = [\"a\"])", "")

	f.Fuzz(func(t *testing.T, build, module string) {
		build, module = bounds.Grown(build, grownSource), bounds.Grown(module, grownSource)
		dir := writeTree(t, map[string]string{
			libFile: oneFunc, rootBuild: build, "MODULE.bazel": module,
		})

		var got claims.Bundle

		var packageErr error

		bounds.Check(t, len(build)+len(module), func() {
			got, packageErr = claims.Package(dir)
			_, _ = claims.Bazel(dir)     //nolint:errcheck // only time and memory count here
			_, _ = claims.Workspace(dir) //nolint:errcheck // only time and memory count here
		})

		for _, warning := range got.Warnings {
			bounds.RoundTrip(t, warning)
		}

		if packageErr != nil {
			bounds.RoundTrip(t, packageErr.Error())

			return
		}

		for i := range got.Properties {
			bounds.RoundTrip(t, got.Properties[i])
		}

		_, err := got.Unbuilt(fuzzHash)
		if err != nil {
			bounds.RoundTrip(t, err.Error())
		}
	})
}

func FuzzHiddenLibrary(f *testing.F) {
	f.Add(") rattle_library(name = \"y\")")
	f.Add("\" ' \"\"\" # [ ( \\")

	f.Fuzz(func(t *testing.T, inner string) {
		const bait = "rattle_library(name = 'zz') "

		build := rulesLoad + "# " + bait + without(inner, "\n", "\r") + "\n" +
			"genrule(name = \"g\", cmd = \"\"\"\n" + bait + without(inner, "\"", "\\", "\r") + "\n\"\"\")\n" +
			"rattle_library(name = \"demo\")\n"

		got, err := claims.Package(writeTree(t, map[string]string{
			libFile: oneFunc, rootBuild: build,
		}))
		if err != nil || len(got.Libraries) != 1 || got.Libraries[0].Library != "demo" {
			t.Fatalf("%q gave %+v, %v", inner, got.Libraries, err)
		}
	})
}
