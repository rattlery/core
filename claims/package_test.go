package claims_test

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
)

const (
	hash      = "sha256:309f3cbb242242718db444b03c3710fa317ea62b654fb490e943de31e34d021d"
	rootBuild = "BUILD.bazel"
	stdBuild  = "std/BUILD.bazel"
	stdLib    = "std/src/lib.rt"

	exampleBuild = "examples/BUILD.bazel"

	fileA = "src/a.rt"
	fileB = "src/b.rt"

	stateProved  = "proved"
	stateAssumed = "assumed"
)

func three() map[string]string {
	library := func(args string) string {
		return rulesLoad + "rattle_library(" + args + ")\n"
	}

	return map[string]string{
		"core/BUILD.bazel":         library(`name = "core", unproved = ["mem-unproved"]`),
		"core/src/lib.rt":          source + "mod mem;\n",
		"core/src/mem.rt":          "mod unproved;\n",
		"core/src/mem/unproved.rt": strings.ReplaceAll(source, "blocks_for", "copy"),
		stdBuild:                   library(`name = "std", deps = ["//core"]`),
		stdLib:                     source,
		otherBuild:                 library(`name = "other"`),
		"other/src/lib.rt":         strings.ReplaceAll(source, "blocks_for", "alone"),
	}
}

func files(t *testing.T, all map[string]string) string {
	t.Helper()

	dir := t.TempDir()
	for name, text := range all {
		write(t, filepath.Join(dir, name), text)
	}

	return dir
}

func TestPackageLeavesOutSamplesAndNestedModules(t *testing.T) {
	t.Parallel()

	lib := func(args string) string {
		return rulesLoad + "rattle_library(" + args + ")\n"
	}
	all := map[string]string{
		"main/BUILD.bazel":         lib(`name = "main", deps = ["//examples/dep"]`),
		"main/src/lib.rt":          source,
		"examples/dep/BUILD.bazel": lib(`name = "dep"`),
		"examples/dep/src/lib.rt":  source,
		exampleBuild:               lib(`name = "main"`),
		"tests/mir/BUILD.bazel":    "[rattle_library(name = n, proved = False) for n in [\"a\"]]\n",
		"other/MODULE.bazel":       "",
		otherBuild:                 lib(`name = "nested"`),
	}

	bundle, err := claims.Package(files(t, all))
	if err != nil {
		t.Fatal(err)
	}

	if len(bundle.Libraries) != 1 || bundle.Libraries[0].Library != "main" {
		t.Errorf("libraries %+v", bundle.Libraries)
	}

	for _, prop := range bundle.Properties {
		if strings.HasPrefix(prop.Covers, "dep") {
			t.Errorf("a sample is claimed: %+v", prop)
		}
	}

	_, err = claims.Locate(files(t, all), "dep")
	if !errors.Is(err, claims.ErrRefused) {
		t.Errorf("a sample is located: %v", err)
	}

	all["examples/dep/BUILD.bazel"] = lib(`name = "dep", unproved = ["x"]`)

	_, err = claims.Package(files(t, all))
	if !errors.Is(err, claims.ErrRefused) {
		t.Errorf("an unproved dependency is taken: %v", err)
	}

	only := map[string]string{
		exampleBuild:          lib(`name = "demo"`),
		"examples/src/lib.rt": source,
	}

	bundle, err = claims.Package(files(t, only))
	if err != nil || len(bundle.Libraries) != 1 {
		t.Errorf("the only library: %+v, %v", bundle.Libraries, err)
	}
}

func TestPackageSkipsAnUnreadableTestFolder(t *testing.T) {
	t.Parallel()

	const unreadable = "[rattle_library(name = n, proved = False) for n in [\"a\"]]\n"

	lib := func(args string) string {
		return rulesLoad + "rattle_library(" + args + ")\n"
	}

	for _, folder := range []string{"test", "tests/mir", "testdata", "examples/tests"} {
		all := map[string]string{
			"examples/geo/BUILD.bazel": lib(`name = "geo"`),
			"examples/geo/src/lib.rt":  source,
			folder + "/BUILD.bazel":    unreadable,
		}

		bundle, err := claims.Package(files(t, all))
		if err != nil || len(bundle.Libraries) != 1 {
			t.Errorf("%s: %+v, %v", folder, bundle.Libraries, err)
		}

		all["examples/geo/BUILD.bazel"] = lib(`name = "geo", deps = ["//` + folder + `:a"]`)

		_, err = claims.Package(files(t, all))
		if !errors.Is(err, claims.ErrRefused) {
			t.Errorf("%s: a dependency on it is taken: %v", folder, err)
		}
	}

	_, err := claims.Package(files(t, map[string]string{"tests/BUILD.bazel": unreadable}))
	if !errors.Is(err, claims.ErrRefused) {
		t.Errorf("nothing else to read: %v", err)
	}
}

func TestPackageOfOneLibraryIsUnchanged(t *testing.T) {
	t.Parallel()

	dir := files(t, map[string]string{
		rootBuild: rulesLoad + `rattle_library(name = "sha1", unproved = ["extra"])
rattle_test(name = "sha1_test", crate = ":sha1")
`,
		libFile:                         source + "mod extra;\nmod two;\n",
		"src/extra.rt":                  source,
		"src/two.rt":                    source,
		"lemmas/Round.antt":             "pub other : x\n",
		"bazel-bin/sha1.verdict.axioms": "axiom a\naxiom a\n",
	})

	one, err := claims.Bazel(dir)
	if err != nil {
		t.Fatal(err)
	}

	all, err := claims.Package(dir)
	if err != nil {
		t.Fatal(err)
	}

	for name, pair := range map[string][2]func() ([]byte, error){
		"built": {
			func() ([]byte, error) { return one.Claims(dir, hash) },
			func() ([]byte, error) { return all.Claims(dir, hash) },
		},
		"unbuilt": {
			func() ([]byte, error) { return one.Unbuilt(hash) },
			func() ([]byte, error) { return all.Unbuilt(hash) },
		},
	} {
		want, wantErr := pair[0]()
		got, gotErr := pair[1]()

		if wantErr != nil || gotErr != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: %s %v, want %s %v", name, got, gotErr, want, wantErr)
		}
	}
}

func TestPackageQualifiesWhatLibrariesShare(t *testing.T) {
	t.Parallel()

	got, err := claims.Package(files(t, three()))
	if err != nil {
		t.Fatal(err)
	}

	status := map[string]string{}
	for _, prop := range got.Properties {
		status[prop.Name] = prop.Status
	}

	const safe = "::memory safe, no undefined behaviour"

	want := map[string]string{
		"core" + safe:            stateAssumed,
		"other" + safe:           stateProved,
		"std" + safe:             stateProved,
		"core::blocks_for":       stateProved,
		"std::blocks_for":        stateProved,
		"core::blocks_for total": stateProved,
		"std::blocks_for total":  stateProved,
		"alone":                  stateProved,
		"alone total":            stateProved,
		"copy":                   stateAssumed,
		"copy total":             stateAssumed,
	}
	if len(got.Properties) != len(want) {
		t.Errorf("properties %v", got.Properties)
	}

	for name, state := range want {
		if status[name] != state {
			t.Errorf("%q is %q in %v", name, status[name], status)
		}
	}

	for _, prop := range got.Properties {
		leans := strings.HasPrefix(prop.Covers, "std")
		if leans != (prop.Scope == "assumes the unproved modules of core") {
			t.Errorf("%q has the scope %q", prop.Name, prop.Scope)
		}
	}

	if !slices.Equal(got.Unproved, []string{"core::mem-unproved"}) {
		t.Errorf("unproved %q", got.Unproved)
	}

	sharedOut(t, &got, len(want))
}

func sharedOut(t *testing.T, got *claims.Bundle, total int) {
	t.Helper()

	var names []string

	for idx := range got.Libraries {
		plan := &got.Libraries[idx]
		for _, prop := range plan.Properties {
			names = append(names, prop.Name)

			if !strings.HasPrefix(prop.Covers, plan.Library) {
				t.Errorf("%s holds %v", plan.Library, prop)
			}
		}
	}

	if len(names) != total {
		t.Errorf("the plans hold %q", names)
	}

	library, err := claims.Library("", got.Properties)
	if err != nil || library != "core" {
		t.Errorf("library %q %v", library, err)
	}
}

func TestOnlyAClaimedLibraryMayLeaveProofsOut(t *testing.T) {
	t.Parallel()

	dir := files(t, three())

	plan, err := claims.Locate(dir, "core")
	if err != nil || !slices.Equal(plan.Unproved, []string{"mem-unproved"}) {
		t.Fatalf("plan %+v %v", plan, err)
	}

	_, err = claims.Locate(dir, "std")
	if !errors.Is(err, claims.ErrRefused) {
		t.Fatalf("an unproved dependency: %v", err)
	}
}

func TestUnprovedModulesByTheirRattleNames(t *testing.T) {
	t.Parallel()

	renamed := func(name string) string { return strings.ReplaceAll(source, "blocks_for", name) }
	dir := files(t, map[string]string{
		libFile:          renamed("root") + "mod a;\nmod b;\nmod c;\n",
		fileA:            "mod under;\n" + renamed("whole"),
		"src/a/under.rt": renamed("below"),
		fileB:            renamed("holds_inline"),
		"src/c/mod.rt":   "mod d;\n" + renamed("kept"),
		"src/c/d.rt":     renamed("deep"),
	})

	status := map[string]string{}
	for _, prop := range claims.SourceProperties(dir, "m", nil, []string{"a", "b-inner", "c-d"}) {
		status[prop.Name] = prop.Status
	}

	for name, want := range map[string]string{
		"root": stateProved, "whole": stateAssumed, "below": stateAssumed, "holds_inline": stateAssumed,
		"kept": stateProved, "deep": stateAssumed,
	} {
		if status[name] != want {
			t.Errorf("%s is %q in %v", name, status[name], status)
		}
	}
}

func TestAnUnprovedNameIsNoFileNameAtDepth(t *testing.T) {
	t.Parallel()

	dir := files(t, map[string]string{
		libFile:      "mod a;\nmod b;\n",
		fileA:        source,
		fileB:        "mod a;\n",
		"src/b/a.rt": strings.ReplaceAll(source, "blocks_for", "deep"),
	})

	for _, prop := range claims.SourceProperties(dir, "m", nil, []string{"a"}) {
		if deep := strings.HasPrefix(prop.Name, "deep"); deep != (prop.Status == stateProved) {
			t.Errorf("%q is %q", prop.Name, prop.Status)
		}
	}
}

func TestAModuleBelowANestedLibFileIsRefused(t *testing.T) {
	t.Parallel()

	dir := files(t, map[string]string{
		rootBuild:      rulesLoad + "rattle_library(name = \"sha1\")\n",
		libFile:        "mod a;\n",
		fileA:          "mod lib;\n",
		"src/a/lib.rt": "mod c;\n",
		"src/a/c.rt":   source,
	})

	_, err := claims.Bazel(dir)
	if !errors.Is(err, claims.ErrRefused) {
		t.Errorf("bazel: %v", err)
	}

	_, err = claims.Package(dir)
	if !errors.Is(err, claims.ErrRefused) {
		t.Errorf("package: %v", err)
	}
}

func TestAnUnprovedModuleLeavesTheWholeCrateAssumed(t *testing.T) {
	t.Parallel()

	for attr, want := range map[string]string{"unproved": stateAssumed, "unproved_tests": stateProved} {
		dir := files(t, map[string]string{
			rootBuild:    rulesLoad + "rattle_library(name = \"sha1\", " + attr + " = [\"bad\"])\n",
			libFile:      "#![never_panics]\nmod bad;\n" + source,
			"src/bad.rt": strings.ReplaceAll(source, "blocks_for", "bad"),
		})

		one, err := claims.Bazel(dir)
		if err != nil {
			t.Fatal(err)
		}

		all, err := claims.Package(dir)
		if err != nil {
			t.Fatal(err)
		}

		for _, props := range [][]claims.Property{one.Properties, all.Properties} {
			for _, prop := range props {
				state := want
				if strings.HasPrefix(prop.Name, "blocks_for") {
					state = stateProved
				}

				if prop.Status != state {
					t.Errorf("%s: %q is %q", attr, prop.Name, prop.Status)
				}
			}
		}
	}
}

func TestUnprovedTestsLeavesOutNothingThatShips(t *testing.T) {
	t.Parallel()

	const (
		listed = `unproved_tests = ["tests"]`
		behind = "#[cfg(test)]\nmod tests;\n"
		beside = "src/tests.rt"
		other  = "src/other.rt"
		folder = "src/a/lib.rt"
		file   = "mod tests;\n"
		deeper = `unproved_tests = ["a-tests"]`
		within = "mod tests {\nfn helper() ensures { true } { }\n}\n"
		nested = "mod a {\n" + within + "}\n"
	)

	for what, one := range map[string]struct {
		attr, declares, file, want string
	}{
		"a file":               {listed, behind, beside, stateProved},
		"a folder":             {listed, behind, "src/tests/lib.rt", stateProved},
		"inside that file":     {`unproved_tests = ["tests-helpers"]`, behind, beside, stateProved},
		"inline, only tests":   {listed, "#[cfg(test)]\n" + within, other, stateProved},
		"inline, ships":        {listed, within, other, stateProved},
		"a file that ships":    {listed, file, beside, stateProved},
		"one module down":      {deeper, nested, other, stateProved},
		"no test module":       {`unproved_tests = ["other"]`, "mod other;\n", other, stateProved},
		"a name of no file":    {`unproved_tests = ["gone"]`, behind, beside, stateProved},
		"under cfg_attr":       {listed, "#[cfg_attr(not(test), allow(unused))]\n" + within, other, stateProved},
		"written by a macro":   {listed, "keep! {\n" + within + "}\n", other, stateProved},
		"two of the same name": {listed, within + "mod a;\n", folder, stateProved},
		"in unproved":          {`unproved = ["tests"]`, behind, beside, stateAssumed},
		"in both lists":        {`unproved = ["tests"], ` + listed, behind, beside, stateAssumed},
		"inline, in unproved":  {`unproved = ["tests"]`, within, other, stateAssumed},
		"down, in unproved":    {`unproved = ["a-tests"]`, nested, other, stateAssumed},
	} {
		child := strings.ReplaceAll(source, "blocks_for", "other")
		if one.file == folder {
			child = within
		}

		plan, err := claims.Bazel(files(t, map[string]string{
			rootBuild: rulesLoad + "rattle_library(name = \"sha1\", " + one.attr + ")\n",
			libFile:   "#![never_panics]\n" + one.declares + source,
			one.file:  child,
		}))
		if err != nil {
			t.Fatal(what, err)
		}

		rootClaims(t, what, plan.Properties, one.want)

		for _, prop := range plan.Properties {
			if prop.Name == "helper" && prop.Status != one.want {
				t.Errorf("%s: %q is %q", what, prop.Name, prop.Status)
			}
		}
	}
}

func TestATestFunctionLeftOutByUnprovedTestsIsAssumed(t *testing.T) {
	t.Parallel()

	const (
		check  = "#[test]\nfn checks() ensures { true } { }\n"
		inline = "mod tests {\n" + check + "}\n"
		listed = `unproved_tests = ["tests"]`
		other  = "src/other.rt"
		deeper = "a module down"
	)

	for what, one := range map[string]struct {
		attr, declares, file, within, want string
	}{
		"inline":         {listed, inline, other, "", stateAssumed},
		"in a file":      {listed, "mod tests;\n", "src/tests.rt", check, stateAssumed},
		deeper:           {`unproved_tests = ["a-tests"]`, "pub mod a;\n", "src/a/tests.rt", check, stateAssumed},
		"not listed":     {`unproved_tests = ["other"]`, inline + "mod other;\n", other, "", stateProved},
		"no list at all": {`proved = True`, inline, other, "", stateProved},
	} {
		tree := map[string]string{
			rootBuild: rulesLoad + "rattle_library(name = \"sha1\", " + one.attr + ")\n",
			libFile:   "#![never_panics]\n" + one.declares + source,
			one.file:  one.within,
		}
		if what == deeper {
			tree["src/a.rt"] = "mod tests;\n"
		}

		plan, err := claims.Bazel(files(t, tree))
		if err != nil {
			t.Fatal(what, err)
		}

		rootClaims(t, what, plan.Properties, stateProved)

		seen := 0

		for _, prop := range plan.Properties {
			if prop.Name == "checks" {
				seen++

				if prop.Status != one.want {
					t.Errorf("%s: %q is %q", what, prop.Name, prop.Status)
				}
			}
		}

		if seen != 1 {
			t.Errorf("%s: %d claims of the test", what, seen)
		}
	}
}

func rootClaims(t *testing.T, what string, props []claims.Property, want string) {
	t.Helper()

	seen := 0

	for _, prop := range props {
		switch {
		case prop.Covers == "crate" || strings.HasPrefix(prop.Name, "blocks_for"):
			seen++

			if prop.Status != want {
				t.Errorf("%s: %q is %q", what, prop.Name, prop.Status)
			}
		default:
		}
	}

	if seen < 2 {
		t.Errorf("%s: %d claims of the root", what, seen)
	}
}

func TestAnUnprovedInlineModuleWithAChildFile(t *testing.T) {
	t.Parallel()

	dir := files(t, map[string]string{
		libFile:              "mod outer {\n    pub mod inner;\n" + source + "}\nmod kept;\n",
		"src/outer/inner.rt": strings.ReplaceAll(source, "blocks_for", "inner"),
		"src/kept.rt":        strings.ReplaceAll(source, "blocks_for", "kept"),
	})

	props := claims.SourceProperties(dir, "m", nil, []string{"outer"})
	if len(props) == 0 {
		t.Fatal("no properties")
	}

	for _, prop := range props {
		if kept := strings.HasPrefix(prop.Name, "kept"); kept != (prop.Status == stateProved) {
			t.Errorf("%q is %q", prop.Name, prop.Status)
		}
	}
}

func TestAnUnprovedNameTooLongToBeAModule(t *testing.T) {
	t.Parallel()

	dir := files(t, map[string]string{
		rootBuild: rulesLoad + "rattle_library(name = \"sha1\", unproved = [\"" + strings.Repeat(
			"-",
			201,
		) + "\"])\n",
		libFile: source,
	})

	_, err := claims.Package(dir)
	if !errors.Is(err, claims.ErrRefused) {
		t.Errorf("package: %v", err)
	}

	_, err = claims.Bazel(dir)
	if !errors.Is(err, claims.ErrBad) {
		t.Errorf("bazel: %v", err)
	}
}

func TestPackageNearTheLimit(t *testing.T) {
	t.Parallel()

	all := map[string]string{}

	for _, name := range []string{"a", "b"} {
		var text strings.Builder

		for idx := range claims.MaxProperties/4 - 1 {
			_, _ = text.WriteString(strings.ReplaceAll(source, "blocks_for", "f"+strconv.Itoa(idx)))
		}

		all[name+"/BUILD.bazel"] = rulesLoad + fmt.Sprintf("rattle_library(name = %q)\n", name)
		all[name+"/src/lib.rt"] = text.String()
	}

	dir := files(t, all)

	got, err := claims.Package(dir)
	if err != nil {
		t.Fatal(err)
	}

	out, err := got.Unbuilt(hash)
	if err != nil || len(got.Properties) != claims.MaxProperties-2 || len(out) == 0 {
		t.Fatalf("%d properties %v", len(got.Properties), err)
	}
}

func TestPackageRefuses(t *testing.T) {
	t.Parallel()

	cases := hostile()
	maps.Copy(cases, decoyed())
	delete(cases, "dep unproved")
	// A library that is not proved is taken beside a proved one.
	delete(cases, "unproved")

	for name, change := range cases {
		bundle, err := claims.Package(workspace(t, change))
		if err != nil && !errors.Is(err, claims.ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}

		for _, plan := range bundle.Libraries {
			if plan.Library == csv && (name != escapedMacro || plan.Package != path.Dir(copyPath)) {
				t.Errorf("%s: csv of %q is claimed", name, plan.Package)
			}
		}
	}

	_, err := claims.Package(t.TempDir())
	if !errors.Is(err, claims.ErrRefused) {
		t.Errorf("no library: %v", err)
	}
}

func TestAllowedAttributes(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"sliced = True":            true,
		"sliced = False":           true,
		"sliced = 1":               false,
		"large = True":             true,
		"large = \"True\"":         false,
		"needs_type_depth = 0":     true,
		"needs_type_depth = 128":   true,
		"needs_type_depth = 129":   false,
		"needs_type_depth = \"9\"": false,
		"needs_type_depth = True":  false,
		"uses_core = True":         true,
		"uses_core = False":        false,
		"uses_core = 1":            false,
	}

	for attr, allowed := range cases {
		dir := workspace(t, map[string]string{
			commonPath: rulesLoad + "rattle_library(name = \"common\", " + attr + ")",
		})

		_, one := claims.Locate(dir, csv)
		_, all := claims.Package(dir)

		for _, err := range []error{one, all} {
			if allowed && err != nil || !allowed && !errors.Is(err, claims.ErrRefused) {
				t.Errorf("%s: %v", attr, err)
			}
		}
	}
}
