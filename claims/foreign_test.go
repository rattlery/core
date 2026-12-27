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
		"b/src/lib.rt":  "mod sys;\n",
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

func pathModule() map[string]string {
	out := oneLibrary("#[path = \"part.txt\"]\nmod part;\n"+source, "")
	out["src/part.txt"] = imports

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
			rootBuild:            rulesLoad + "rattle_library(name = \"c\", " + attr + " = [\"//x\"])\n",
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
		"links C":     {map[string]string{bobName: linked("cc_deps")}, noted, nil},
		"links Rust":  {map[string]string{bobName: linked("rust_deps")}, noted, nil},
		"foreign":     {map[string]string{bobName: dep(imports, manifestOf(t))}, noted, nil},
		"one missing": {map[string]string{bobName: dep("", manifestOf(t, depBelow))}, rests, []string{depBelow + " 1.0.0"}},
		"further down": {map[string]string{
			bobName: dep("", manifestOf(t, depBelow)), depBelow: dep(imports, manifestOf(t)),
		}, noted, nil},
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
	`s":"Whenever blocks_for returns, this holds of its result","covers":"a::blocks_for","state` +
	`ment":"requires { n \u003c= 10 }\nensures { n \u003c= result }"}],"unproved_modules":[],"a` +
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
		"no scope":      {"", claims.ForeignScope, safe},
		"another scope": {"rests on x", "rests on x; " + claims.ForeignScope, safe},
		"gained a name": {"", claims.ForeignScope, "a::" + safe},
		"gained both":   {"rests on x", "rests on x; " + claims.ForeignScope, "a::" + safe},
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
