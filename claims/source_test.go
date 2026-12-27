package claims_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
)

const (
	ioFile    = "src/io.rt"
	lemmaFile = "lemmas/L.antt"
	fermat    = "∀ a b c n. 2 < n → a ^ n + b ^ n ≡ c ^ n → a ≡ 0"
	template  = "fn fermat() ensures { " + fermat + " } { }"
	demoBuild = rulesLoad + `rattle_library(name = "demo")`
	oneFunc   = "pub fn one() -> u8 ensures { result ≡ 1 } { 1 }\n"
	oneClaim  = "one: ensures { result ≡ 1 }"

	partial    = "#[partial]\npub fn boom() { panic!() }\n"
	allTotal   = "crate total: "
	everyTrait = "proved: for every implementation of the trait"
	openGroup  = "line 2: a comment, a string or a group"
	unreadCode = "except code that is not read"
)

// shown gives the name and statement of each claim.
func shown(props []claims.Property) []string {
	out := make([]string, 0, len(props))
	for _, prop := range props {
		out = append(out, prop.Name+": "+prop.Statement)
	}

	return out
}

func wantShown(t *testing.T, files map[string]string, want []string) {
	t.Helper()

	got := shown(claims.SourceProperties(writeTree(t, files), "demo", nil, nil))
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestOnlyCodeIsClaimed(t *testing.T) {
	t.Parallel()

	for name, before := range map[string]string{
		"comments":             "/* " + template + " */\n// " + template,
		"ghost line comment":   "ghost {\n  -- " + template + "\n  from std.List use map\n};",
		"ghost block comment":  "ghost {\n  {- " + template + " -}\n};",
		"named ghost":          "ghost size: { ℕ } = { 1 -- } " + template + "\n};",
		"ghost string":         "ghost { x = \"} " + template + " \" };",
		"quote as a character": "const Q: [char; 2] = ['\\'','\"']; /* \" " + template + " \" \" */",
		"byte and raw text":    "const Q: &[u8] = br#\"\" " + template + " \"#; const B: u8 = b'\"';",
		"macro with a space":   "macro_rules ! never { () => { " + template + " } }",
		"macro with raw name":  "macro_rules! r#match { () => { " + template + " } }",
		"macro by path":        "a::b! { " + template + " }",
		"proof in a function":  "fn f() { prove! { -- } " + template + "\n } }",
		"nested block comment": "/* /* */ " + template + " */",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantShown(t, map[string]string{libFile: before + "\n" + oneFunc}, []string{oneClaim})
		})
	}
}

func TestCodeBesideWhatLooksLikeText(t *testing.T) {
	t.Parallel()

	for name, before := range map[string]string{
		"a negated condition": "fn f() { if !done { g() } while !(a) { } return !{ true }; }",
		"a lifetime":          "struct S<'a>(&'a str); impl<'a> S<'a> { fn g(&'a self) {} }",
		"a const argument":    "struct S<const N: usize>; impl T<{ 1 }> for S<{ 2 }> {}",
		"names of clauses":    "fn f(spec: u8) -> spec { let always = canceled { x: 1 }; always }",
		"a raw identifier":    "fn r#type() { let r#ghost = 1; }",
		"a loop on a binding": "fn f() { for x in spec { g(x) } match always { _ => {} } }",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantShown(t, map[string]string{libFile: before + "\n" + oneFunc}, []string{oneClaim})
		})
	}
}

func TestClausesAreWhole(t *testing.T) {
	t.Parallel()

	for name, row := range map[string][]string{
		"line comment with a brace": {
			"ensures {\n sorted result --}\n ⊎ ⊤\n}", "f: ensures { sorted result --}\n⊎ ⊤ }",
		},
		"block comment with a brace": {
			"ensures { sorted {-}-} ⊎ ⊤ }", "f: ensures { sorted {-}-} ⊎ ⊤ }",
		},
		"precondition with a brace in a comment": {
			"requires {\n ⊤ --}\n × ⊥\n} ensures { ⊤ }", "f: requires { ⊤ --}\n× ⊥ }\nensures { ⊤ }",
		},
		"starred precondition": {
			"ensures { ⊤ } requires* { ⊥ }", "f: requires* { ⊥ }\nensures { ⊤ }",
		},
		"named starred precondition after a ghost argument": {
			"ensures { ⊤ } ghost n: { ℕ } requires * mem { ⊥ }",
			"f: ghost n: { ℕ }\nrequires* { ⊥ }\nensures { ⊤ }",
		},
		"ghost argument after the postcondition": {
			"ensures { a } ghost no: { ⊥ -- }\n }", "f: ghost no: { ⊥ -- } }\nensures { a }",
		},
		"clauses after a starred one": {
			"ensures* { a } ensures { b } always { c } ensures last { d }",
			"f.1: ensures { b }", "f.last: ensures { d }",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantShown(
				t,
				map[string]string{libFile: "pub fn f() -> u8 " + row[0] + " { 1 }"},
				row[1:],
			)
		})
	}
}

func TestLemmasAreReadAsAnTT(t *testing.T) {
	t.Parallel()

	hidden := "pub fermat : " + fermat + "\n"

	for name, row := range map[string][]string{
		"dashes inside a name":       {"pub x : ⊤\nx = tt--{-\n" + hidden + "-}\n", "x: ⊤"},
		"a quote as a byte":          {"pub x : ℕ\nx = b'\"'\n{- \"\n" + hidden + "-}\n", "x: ℕ"},
		"a comment before the colon": {"pub f {-}: " + fermat + " -} : ⊤\nf = tt\n", "f: ⊤"},
		"a blank line and a comment": {"pub f : A\n\n-- note\n  → B\nf = x\n  y\n", "f: A → B"},
		"an open string ends":        {"x = \"{-\npub f : ⊤\n", "f: ⊤"},
		"a comment over lines":       {"pub f :\n{-\n  " + fermat + "\n-}\n  ⊤\nf = tt\n", "f:  ⊤"},
		"a line comment between":     {"pub f : (A) -- a\n  --\n  ⊎ ⊤\nf = x\n", "f: (A) ⊎ ⊤"},
		"comments beside a line":     {"pub f : A\n{- c -} → {- d -} B\nf = x\n", "f: A → B"},
		"a string of its own":        {"pub f : \"a\" ≡\n  \"-- b\"\nf = x\n", "f: \"a\" ≡ \"-- b\""},
		"a bracket closed below":     {"pub f : (A\n) ⊎ ⊤\nf = x\n", "f: (A ) ⊎ ⊤"},
		"a module's parameters": {
			"module (no : ⊥)\npub f : A\nf = x\npub g : B\n",
			"f: module (no : ⊥)\nA", "g: module (no : ⊥)\nB",
		},
		"parameters over lines": {
			"from a use b\nmodule {ℓ} -- (c)\n  {no : ⊥}\n\npub f : A\n",
			"f: module {ℓ} {no : ⊥}\nA",
		},
		"parameters in other brackets": {"module⦃ no : ⊥ ⦄\npub f : A\n", "f: module⦃ no : ⊥ ⦄\nA"},
		"a module's levels":            {"module {ℓ}\npub f : A\n", "f: A"},
		"a name that starts as module": {"module-x : ℕ\npub f : A\n  module (b : C)\n", "f: A module (b : C)"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantShown(t, map[string]string{lemmaFile: row[0]}, row[1:])
		})
	}
}

// wantScopes takes the root of a crate whose other module has a partial function.
func wantScopes(t *testing.T, code string, want []string) {
	t.Helper()

	dir := writeTree(t, map[string]string{libFile: code, ioFile: partial})
	props := claims.SourceProperties(dir, "demo", nil, nil)
	got := make([]string, 0, len(props))

	for _, prop := range props {
		got = append(got, prop.Name+": "+prop.Scope)
	}

	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestCrateMarksNameWhatTheyLeaveOut(t *testing.T) {
	t.Parallel()

	for name, row := range map[string][]string{
		"nothing":      {"#![total]\npub fn f() {}", allTotal},
		"one function": {"#![total]\n" + partial, "crate total: except 1 function marked partial"},
		"functions in modules": {
			"#![total]\nmod io;\n" + partial, "crate total: except 2 functions marked partial",
		},
		"only a test":    {"#![total]\n#[cfg(test)]\nmod tests { " + partial + " }", allTotal},
		"partial derive": {"#![total]\n#[partial]\nstruct S;", "crate total: except 1 type marked partial"},
		"contracts": {
			"#![total]\n#![never_panics]\nfn f() total_if { a } {}\nfn g() panics_only_if { a } {}",
			"crate total: except 2 functions with total_if or panics_only_if",
			"crate never_panics: except 1 function with panics_only_if",
		},
		"a macro": {
			"#![total]\n#![never_panics]\nmacro_rules! m { () => { #[partial] fn f() {} } }",
			"crate total: except functions that macros write", "crate never_panics: ",
		},
		"a module elsewhere": {
			"#![total]\n#[path = \"x.rt\"]\nmod other;",
			"crate total: except code that is not read",
		},
		"an inline module": {partial + "mod quiet { #![never_panics]\n pub fn a() {} }"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantScopes(t, row[0], row[1:])
		})
	}
}

func TestCrateMarksNameWhatIsNotRead(t *testing.T) {
	t.Parallel()

	for name, row := range map[string][]string{
		"a spec of its own": {
			"#![total]\n#![never_panics]\nfn f() spec { λ run. partial a requires run ensures } {}",
			"crate total: except 1 function with a separate spec",
			"crate never_panics: except 1 function with a separate spec",
		},
		"a spec that adds a limit": {
			"#![total]\nfn f() spec { λ run. limited_to (a b) this-clauses run } {}", allTotal,
		},
		"a closure's spec": {
			"#![total]\nfn f() { let g = || -> () spec { λ run. partial a } { loop {} }; }",
			"crate total: except 1 function with a separate spec",
		},
		"partial under a cfg_attr": {
			"#![total]\n#[cfg_attr(unix, partial)]\nfn f() {}", allTotal + unreadCode,
		},
		"a module in a macro's argument": {
			"#![total]\nmacro_rules! m { ($i:item) => { $i } }\nm! { mod io; }",
			allTotal + unreadCode,
		},
		"a module that a macro writes": {
			"#![total]\nmacro_rules! m { ($n:ident) => { mod $n; } }\nm!(io);",
			allTotal + unreadCode,
		},
		"a module in an attribute": {"#![total]\n#[x({ mod io; })]\nfn f() {}", allTotal},
		"a macro of another crate": {"#![total]\nother::m!();", allTotal + unreadCode},
		"a macro brought by a use": {
			"#![total]\nuse other::{a, m};\nmacro_rules! m { () => {} }\nm!();",
			allTotal + unreadCode,
		},
		"a macro of a module beside it": {
			"#![total]\nmod own { macro_rules! m { () => {} } }\nuse own::m;\nm!();", allTotal,
		},
		"a module of that name elsewhere": {
			"#![total]\nmod b { mod own { } }\nuse own::m;\nmacro_rules! m { () => {} }\nm!();",
			allTotal + unreadCode,
		},
		"a derive of another crate": {
			"#![total]\n#[derive(Clone, other::Make)]\nstruct S;", allTotal + unreadCode,
		},
		"a macro of another crate in a body": {
			"#![total]\nfn f() { other::h!() }", allTotal + unreadCode,
		},
		"macros that are known": {
			"#![total]\n#[derive(Clone, std::fmt::Debug)]\nstruct S;\nmacro_rules! m { () => " +
				"{ fn g() { assert!(true) } } }\nm!();\nstd::thread_local! {}\nfn f() { core::ptr::addr_of!(x); }",
			allTotal,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantScopes(t, row[0], row[1:])
		})
	}
}

func TestFunctionsWithoutABody(t *testing.T) {
	t.Parallel()

	for source, want := range map[string]string{
		"trait T { fn f() ensures { ⊤ }; }":                    everyTrait,
		"trait T { fn f() ensures { ⊤ } { } }":                 everyTrait,
		"trait T: A<m! {}> { fn f() ensures { ⊤ }; }":          everyTrait,
		"trait T where u8: A<m! {}> { fn f() ensures { ⊤ }; }": everyTrait,
		"trait T: A<m!()> { fn f() ensures { ⊤ }; }":           everyTrait,
		"extern \"C\" { fn f() ensures { ⊤ }; }":               "assumed: assumed of foreign code",
		"extern \"C\" fn f() ensures { ⊤ } { }":                "proved: ",
	} {
		got := claims.SourceProperties(
			writeTree(t, map[string]string{libFile: source}),
			"demo",
			nil,
			nil,
		)
		if len(got) != 1 || got[0].Status+": "+got[0].Scope != want {
			t.Errorf("%s: got %+v, want %q", source, got, want)
		}
	}
}

func TestWhatCannotBeReadIsWarnedOf(t *testing.T) {
	t.Parallel()

	for name, row := range map[string][]string{
		"no end":   {oneFunc + "ghost {\n" + template, openGroup},
		"two ways": {"fn f() { x spec { -- }\n } }\n" + oneFunc, "line 1: a brace here"},
		"proof in an attribute": {
			oneFunc + "#[error(prove! { -- }))]\n" + template + "\n })] struct S;",
			openGroup,
		},
		"closure in an attribute": {
			oneFunc + "#[error(|| -> u8 ensures { ⊤ -- }))]\n" + template + "\n } { 1 })] struct S;",
			openGroup,
		},
		"open attribute": {oneFunc + "#[error(\n" + template, openGroup},
		"too deep":       {oneFunc + "const X: T = " + strings.Repeat("(", 5000), "line 2: the brackets here"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := claims.Package(files(t, map[string]string{
				rootBuild: demoBuild, libFile: row[0],
			}))
			if err != nil {
				t.Fatal(err)
			}

			if !slices.Contains(shown(got.Properties), oneClaim) || len(got.Warnings) != 1 ||
				!strings.Contains(got.Warnings[0], "src/lib.rt\" "+row[1]) {
				t.Errorf("got %q, warnings %q", shown(got.Properties), got.Warnings)
			}
		})
	}
}

// A reader whose time grows with the square of the size needs hours for these.
func TestReadingStaysLinear(t *testing.T) {
	t.Parallel()

	for _, unit := range []string{
		"a!(", "#[x(", "#[error(prove! {", "mod a{ #![cfg(x)] ", "module (", "a::",
		"#[cfg(", "#[cfg(x)] ", "#[cfg(x)] fn f() {}\n", "fn f() ensures {", "r\"\n", "mod a{",
		"fn f() { x spec {{-}} }\n", "#[total] ", "fn f() { ghost { \" } }\n", "mod a;", "'", "/*", "f<",
	} {
		t.Run(unit, func(t *testing.T) {
			t.Parallel()

			text := strings.Repeat(unit, 1<<20/len(unit))
			claims.SourceProperties(writeTree(t, map[string]string{
				libFile: text, lemmaFile: text,
			}), "demo", nil, nil)
		})
	}
}

func TestCutStatementsSaySo(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("easy ", 450) + "⊎ ⊤"
	got := claims.SourceProperties(writeTree(t, map[string]string{
		libFile: "fn f() ensures { " + long + " } {}", lemmaFile: "pub g : " + long,
	}), "demo", nil, nil)

	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}

	for _, prop := range got {
		if prop.Scope != "the statement is longer and is cut here" {
			t.Errorf("%s: scope %q", prop.Name, prop.Scope)
		}
	}
}

func TestAnInnerCfgKeepsWhatIsOutside(t *testing.T) {
	t.Parallel()

	for _, inner := range []string{
		"mod tests { #![cfg(test)] fn f() {} }\n",
		"mod a { mod b { #![cfg(x)] " + template + " } fn g() { } }\n",
		"mod a { mod b { } #![cfg(x)] " + template + " }\n",
	} {
		wantShown(t, map[string]string{libFile: inner + oneFunc}, []string{oneClaim})
	}
}

func TestLongBuildFilesAreRead(t *testing.T) {
	t.Parallel()

	double := strings.Repeat("A = A + A\n", 60)

	for name, text := range map[string]string{
		"brackets": "X = " + strings.Repeat("[", 1<<21), "calls": strings.Repeat("a(", 1<<19),
		"names": strings.Repeat("a(name = ", 1<<17), "strings": "A = \"abcdefgh\"\n" + double,
		"lists": "A = [\"a\"]\n" + double, "libraries": strings.Repeat("rattle_library(", 1<<16),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := claims.Package(files(t, map[string]string{
				"a/BUILD.bazel": demoBuild, "a/src/lib.rt": oneFunc, "b/BUILD": text,
			}))
			if err != nil || !slices.Contains(shown(got.Properties), oneClaim) {
				t.Errorf("got %+v, %v", got, err)
			}
		})
	}
}

func TestUnprovedLibrariesLeftAsideAreNamed(t *testing.T) {
	t.Parallel()

	got, err := claims.Package(files(t, map[string]string{
		rootBuild:             demoBuild,
		libFile:               oneFunc,
		"engine/MODULE.bazel": "",
		"engine/BUILD":        rulesLoad + "rattle_library(name = \"engine\", proved = False)\n",
		"bench/BUILD":         rulesLoad + "rattle_library(name = \"speed\", proved = False)\n",
		"examples/BUILD":      rulesLoad + `rattle_library(name = "sample")`,
	}))
	if err != nil {
		t.Fatal(err)
	}

	want := []string{
		"\"engine/BUILD\" line 2: the rattle_library \"engine\" sets proved = False and is not claimed, " +
			"as its folder has its own MODULE.bazel",
		"\"bench/BUILD\" line 2: the rattle_library \"speed\" sets proved = False and is not claimed, " +
			"as its folder is one for samples",
	}
	if !slices.Equal(got.Warnings, want) {
		t.Errorf("got %q", got.Warnings)
	}
}

func FuzzSource(f *testing.F) {
	f.Add(contractSample, "pub x : ⊤\nx = tt--{-\n-}\n", "load(\"a\")\nX = [\"a\" + B]\n")
	f.Add("ghost { -- }\n };\nfn f() { x spec { b'}' } }", "x = b'\"'\n{- «a b» -}", "a(name = b(")
	f.Add(
		"#[x(|| ensures { -- })]\n })] fn f() ensures { a } ghost n: { b } {}",
		"module (a : b)\npub f : \"a\" {-\n-}\n) c\n",
		"",
	)
	f.Add(
		"#![total]\nmacro_rules! m { ('\\'') => {} }\nr#\"",
		"\"\\\n«",
		"rattle_library(name = \"x\")",
	)
	f.Add(
		"#[cfg(a)] impl<const N: usize> T<{ N }> for X {} trait T { fn f() requires* a { ",
		"",
		"",
	)

	f.Fuzz(func(t *testing.T, code, lemmas, build string) {
		dir := writeTree(t, map[string]string{
			libFile: code, lemmaFile: lemmas, rootBuild: build,
		})

		for _, prop := range claims.SourceProperties(dir, "demo", nil, nil) {
			_, body, clause := strings.Cut(prop.Statement, "ensures { ")
			body, _, _ = strings.Cut(strings.TrimSuffix(body, " }"), "\n")

			if clause && len(body) < 100 && !strings.Contains(code, strings.TrimSpace(body)) {
				t.Fatalf("%q is not in the source", prop.Statement)
			}
		}

		_, err := claims.Package(dir)
		if err == nil && !strings.Contains(build, "rattle_library") {
			t.Fatal("claims without a library")
		}
	})
}
