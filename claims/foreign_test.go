package claims_test

import (
	"slices"
	"testing"

	"github.com/rattlery/core/archive"
	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/recheck"
)

const (
	imports  = "unsafe extern \"C\" {\n    fn getpid() -> i32 ensures { result ≡ 7 };\n}\n"
	depBelow = "cat/dep"
	restsX   = "rests on x"
)

func oneLibrary(source, deps string) map[string]string {
	return map[string]string{
		rootBuild: rulesLoad + "rattle_library(name = \"a\"" + deps + ")\n",
		libFile:   source,
	}
}

func memorySafety(t *testing.T, got *claims.Bundle) claims.Property {
	t.Helper()

	if len(got.Properties) == 0 {
		t.Fatal("no properties")
	}

	return got.Properties[0]
}

func TestForeignCodeScopesMemorySafety(t *testing.T) {
	t.Parallel()

	below := map[string]string{
		rootBuild:       rulesLoad + "rattle_library(name = \"a\", deps = [\"//b\"])\n",
		libFile:         source,
		"b/BUILD.bazel": rulesLoad + "rattle_library(name = \"b\")\n",
		bSource:         "mod sys;\n",
		"b/src/sys.rt":  imports,
	}

	for name, row := range map[string]struct {
		files map[string]string
		want  string
	}{
		"own block":    {oneLibrary(imports+source, ", cc_deps = []"), claims.ForeignScope},
		"below":        {below, claims.ForeignScope},
		"by a macro":   {oneLibrary("m!(extern \"C\" {});\n"+source, ""), claims.ForeignScope},
		"by path":      {pathModule(), claims.ForeignScope},
		"a note":       {noted(), ""},
		"only a word":  {oneLibrary("// extern \"C\" { fn f(); }\n"+source, ""), ""},
		"only exports": {oneLibrary("pub extern \"C\" fn f() {}\n"+source, ""), ""},
		"only a crate": {oneLibrary("extern crate alloc;\n"+source, ""), ""},
	} {
		dir := files(t, row.files)

		got, err := claims.Package(dir)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		safe := memorySafety(t, &got)
		if safe.Scope != row.want || safe.Status != stateProved {
			t.Errorf("%s: %+v", name, safe)
		}
	}
}

func noted() map[string]string {
	out := oneLibrary("fn q(path: u8) {}\n"+source, "")
	out["src/NOTES.md"] = imports

	return out
}

func pathModule() map[string]string {
	out := oneLibrary("#[path = \"part.rs\"]\nmod part;\n"+source, "")
	out["src/part.rs"] = imports

	return out
}

func TestForeignCodeInASingleLibraryPlan(t *testing.T) {
	t.Parallel()

	dir := files(t, oneLibrary(imports+source, ""))

	alone, err := claims.Bazel(dir)
	if err != nil || alone.Properties[0].Scope != claims.ForeignScope {
		t.Errorf("Bazel: %+v, %v", alone.Properties, err)
	}

	located, err := claims.Locate(dir, "a")
	if err != nil || located.Properties[0].Scope != claims.ForeignScope {
		t.Errorf("Locate: %+v, %v", located.Properties, err)
	}
}

func TestForeignDependencyAttributeIsNotTaken(t *testing.T) {
	t.Parallel()

	for _, attr := range []string{"cc_deps", "rust_deps"} {
		_, err := claims.Package(files(t, oneLibrary(source, ", "+attr+" = [\":x\"]")))
		if err == nil {
			t.Error(attr)
		}
	}
}

func TestForeignCodeOfDependencies(t *testing.T) {
	t.Parallel()

	own := oneLibrary(source, ", deps = [\""+bobLib+"\"]")
	own[archive.ManifestName] = manifestOf(t, bobName)

	dep := func(src, manifest string) string {
		return files(t, map[string]string{
			rootBuild:            rulesLoad + "rattle_library(name = \"c\")\n",
			libFile:              src,
			archive.ManifestName: manifest,
		})
	}
	linked := func(attr string) string {
		return files(t, map[string]string{
			rootBuild:            rulesLoad + "rattle_library(name = \"c\", " + attr + ")\n",
			libFile:              source,
			archive.ManifestName: manifestOf(t),
		})
	}
	rests := "rests on " + bobName + " 1.0.0"
	noted := rests + "; " + claims.ForeignScope

	for name, row := range map[string]struct {
		sources   map[string]string
		scope     string
		unchecked []string
	}{
		"no sources":  {nil, rests, []string{bobName + " 1.0.0"}},
		"clean":       {map[string]string{bobName: dep("", manifestOf(t))}, rests, nil},
		"links C":     {map[string]string{bobName: linked(`cc_deps = ["//x"]`)}, noted, nil},
		"links Rust":  {map[string]string{bobName: linked(`rust_deps = ["//x"]`)}, noted, nil},
		"selects C":   {map[string]string{bobName: linked(`cc_deps = select({})`)}, noted, nil},
		"foreign":     {map[string]string{bobName: dep(imports, manifestOf(t))}, noted, nil},
		"one missing": {map[string]string{bobName: dep("", manifestOf(t, depBelow))}, rests, []string{depBelow + " 1.0.0"}},
		"further down": {map[string]string{
			bobName: dep("", manifestOf(t, depBelow)), depBelow: dep(imports, manifestOf(t)),
		}, noted, nil},
		"no BUILD": {map[string]string{bobName: files(t, map[string]string{
			libFile: imports, archive.ManifestName: manifestOf(t),
		})}, rests, []string{bobName + " 1.0.0"}},
		"unreadable": {map[string]string{bobName: t.TempDir()}, rests, []string{bobName + " 1.0.0"}},
	} {
		got, err := claims.Package(
			files(t, own),
			claims.Options{Sources: row.sources, StatedNames: false, RepoRules: false},
		)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if safe := memorySafety(t, &got); safe.Scope != row.scope ||
			!slices.Equal(got.Unchecked, row.unchecked) {
			t.Errorf("%s: scope %q, unchecked %q", name, safe.Scope, got.Unchecked)
		}
	}
}

const unchangedWire = `{"rattlec":"rattle sha256:309f3cbb24224271","compiler_hash":"sha256:309f3cbb242242718db444` +
	`b03c3710fa317ea62b654fb490e943de31e34d021d","properties":[{"name":"memory safe, no undefin` +
	`ed behaviour","status":"assumed","covers":"a"},{"name":"blocks_for total","status":"assume` +
	`d","says":"Never panics and always ends, when n \u003c= 10","covers":"a::blocks_for","stat` +
	`ement":"#[total]\nrequires { n \u003c= 10 }"},{"name":"blocks_for","status":"assumed","say` +
	`s":"Whenever blocks_for returns, this holds of its result","covers":"a::blocks_for",` +
	`"statement":"requires { n \u003c= 10 }\nensures { n \u003c= result }"}],"unproved_modules":[],"a` +
	`xioms":0,"holes":0,"contract_share":0}`

func TestForeignCodeLeavesOtherClaimsAsTheyWere(t *testing.T) {
	t.Parallel()

	got, err := claims.Package(files(t, oneLibrary(source, "")))
	if err != nil {
		t.Fatal(err)
	}

	raw, err := got.Unbuilt(hash)
	if err != nil || string(raw) != unchangedWire {
		t.Errorf("%v\n%s", err, raw)
	}
}

func TestClaimsFromBeforeTheForeignScopeStillHold(t *testing.T) {
	t.Parallel()

	const safe = "memory safe, no undefined behaviour"

	for name, row := range map[string]struct{ published, scope, declared string }{
		"no scope":       {"", claims.ForeignScope, safe},
		"another scope":  {restsX, restsX + "; " + claims.ForeignScope, safe},
		"gained a name":  {"", claims.ForeignScope, "a::" + safe},
		"gained both":    {restsX, restsX + "; " + claims.ForeignScope, "a::" + safe},
		"label dropped":  {claims.ForeignScope, "", safe},
		"dropped, named": {restsX + "; " + claims.ForeignScope, restsX, "a::" + safe},
	} {
		claimed := []claims.Property{
			{
				Name: safe, Status: stateProved, Covers: "a", Scope: row.published,
				Says: "", Statement: "",
			},
		}
		statuses := []recheck.Status{
			{
				Name: row.declared, Status: "accepted", Covers: "a", Scope: row.scope,
				Says: "", Statement: "",
			},
		}

		outcome, _, err := recheck.Check(claimed, statuses)
		if err != nil || outcome != recheck.Match {
			t.Errorf("%s: %s, %v", name, outcome, err)
		}
	}
}

func TestForeignCodeReadsAsTheCompilerDoes(t *testing.T) {
	t.Parallel()

	for name, row := range map[string]struct{ text, want string }{
		"comment ends in quote": {"// the C side of \"\n" + imports, claims.ForeignScope},
		"doc comment":           {"/// Wraps \"getpid\"\n" + imports, claims.ForeignScope},
		"nested comment":        {"/* /* \" */ */\n" + imports, claims.ForeignScope},
		"lifetime":              {"fn f<'a>(x: &'a u8) {}\n" + imports, claims.ForeignScope},
		"quote char":            {"const Q: char = '\"';\nconst B: u8 = b'\"';\n" + imports, claims.ForeignScope},
		"string after comment":  {"// say \"\nfn f() -> &'static str { \"extern\" }\n", ""},
		"raw strings":           {"fn f() { (r##\"\"# extern \"##, br\"extern\", c\"extern\", b\"extern\"); }\n", ""},
	} {
		got, err := claims.Package(files(t, oneLibrary(row.text+source, "")))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if safe := memorySafety(t, &got); safe.Scope != row.want {
			t.Errorf("%s: %q", name, safe.Scope)
		}
	}
}

func TestForeignCodeBehindUnreadSrcs(t *testing.T) {
	t.Parallel()

	own := oneLibrary(source, ", deps = [\""+bobLib+"\"]")
	own[archive.ManifestName] = manifestOf(t, bobName)
	rests := "rests on " + bobName + " 1.0.0"

	for name, row := range map[string]struct {
		attrs  string
		unread bool
	}{
		"filegroup":        {`srcs = [":s"]`, true},
		"bare target":      {`srcs = ["s"]`, true},
		"select":           {`srcs = select({"//conditions:default": ["ffi/lib.rt"]})`, true},
		"file label":       {`srcs = ["//ffi:lib.rt"]`, true},
		"repository label": {`srcs = ["@x//:lib.rt"]`, true},
		"generated":        {`srcs = ["src/lib.rt", ":g"]`, true},
		"unreadable call":  {`deps = select({})`, true},
		"star name":        {`srcs = ["src/lib.rt", "all*"]`, true},
		"star beside glob": {`srcs = glob(["src/**"]) + ["all*"]`, true},
		"glob beside star": {`srcs = ["all*"] + glob(["src/**"])`, true},
		"missing file":     {`srcs = ["gone.txt"]`, true},
		"data file":        {`srcs = ["src/lib.rt", "src/usage.txt"]`, false},
		"file in a glob":   {`srcs = glob(["*.rs", "gone.toml"])`, false},
		"glob and list":    {`srcs = glob(["src/**"]) + ["src/usage.txt"]`, false},
		"plain files":      {`srcs = ["src/lib.rt"]`, false},
		"glob":             {`srcs = glob(["src/**"])`, false},
	} {
		dep := files(t, map[string]string{
			rootBuild: rulesLoad + "filegroup(name = \"s\", srcs = [\"ffi/lib.rt\"])\n" +
				"rattle_test(name = \"t\", deps = select({}))\n" +
				"rattle_library(name = \"c\", " + row.attrs + ")\n",
			libFile:              source,
			"src/usage.txt":      "",
			"ffi/lib.rt":         imports,
			archive.ManifestName: manifestOf(t),
		})

		got, err := claims.Package(
			files(t, own),
			claims.Options{
				Sources:     map[string]string{bobName: dep},
				StatedNames: false,
				RepoRules:   false,
			},
		)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		var want []string
		if row.unread {
			want = []string{bobName + " 1.0.0"}
		}

		safe := memorySafety(t, &got)
		if safe.Scope != rests || !slices.Equal(got.Unchecked, want) {
			t.Errorf("%s: scope %q, unchecked %q", name, safe.Scope, got.Unchecked)
		}
	}
}

func TestForeignCodeBroughtInFromOutsideSources(t *testing.T) {
	t.Parallel()

	for name, row := range map[string]struct {
		text      string
		unchecked bool
	}{
		"include":          {"include!(\"../ffi/x.rs\");\n", true},
		"include built":    {"include!(concat!(env!(\"OUT_DIR\"), \"/x.rs\"));\n", true},
		"include renamed":  {"use core::include as take;\n", true},
		"path":             {"#[path = \"../ffi/x.rs\"]\nmod x;\n", true},
		"raw path":         {"# [ r#path = r\"../ffi/x.rs\" ]\nmod x;\n", true},
		"escaped path":     {"#[path = \"\\x2e./ffi/x.rs\"]\nmod x;\n", true},
		"cfg_attr":         {"#[cfg_attr(unix, path = \"../ffi/x.rs\")]\nmod x;\n", true},
		"in inline mods":   {"mod a { mod b {\n#[path = \"part.rs\"]\nmod x;\n} }\n", true},
		"not a source":     {"#[path = \"part.txt\"]\nmod part;\n", true},
		"a named source":   {"include!(\"part.rs\");\n#[path = \"part.rs\"]\nmod part;\n", false},
		"only in a string": {"const S: &str = \"include!(\\\"x\\\") #[path]\";\n", false},
	} {
		tree := oneLibrary(row.text+source, "")
		tree["src/part.rs"], tree["src/part.txt"], tree["ffi/x.rs"] = "", imports, imports

		got, err := claims.Package(files(t, tree))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		var want []string
		if row.unchecked {
			want = []string{libFile}
		}

		if safe := memorySafety(t, &got); safe.Scope != "" || !slices.Equal(got.Unchecked, want) {
			t.Errorf("%s: scope %q, unchecked %q", name, safe.Scope, got.Unchecked)
		}
	}
}

func TestForeignCodeInSourcesThatSrcsNames(t *testing.T) {
	t.Parallel()

	tree := oneLibrary(
		"#[path = \"../ffi/x.rs\"]\nmod x;\n"+source,
		", srcs = glob([\"src/**\", \"ffi/*.rs\"])",
	)
	tree["ffi/x.rs"] = imports

	got, err := claims.Package(files(t, tree))
	if err != nil {
		t.Fatal(err)
	}

	if safe := memorySafety(t, &got); safe.Scope != claims.ForeignScope {
		t.Errorf("scope %q, unchecked %q, warnings %q", safe.Scope, got.Unchecked, got.Warnings)
	}
}

func TestForeignCodeThroughAnAlias(t *testing.T) {
	t.Parallel()

	got, err := claims.Package(files(t, map[string]string{
		rootBuild: rulesLoad + "rattle_library(name = \"a\", deps = [\"//b:other\"])\n",
		libFile:   source,
		"b/BUILD.bazel": rulesLoad + "rattle_library(name = \"b\")\n" +
			"alias(name = \"other\", actual = \":b\")\n",
		bSource: imports,
	}))
	if err != nil {
		t.Fatal(err)
	}

	if len(got.Libraries) != 2 || len(got.Warnings) > 0 {
		t.Fatalf("%+v, %q", got.Libraries, got.Warnings)
	}

	for _, plan := range got.Libraries {
		if scope := plan.Properties[0].Scope; scope != claims.ForeignScope {
			t.Errorf("%s: %q", plan.Library, scope)
		}
	}
}
