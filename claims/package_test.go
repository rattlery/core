package claims_test

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
)

const (
	hash     = "sha256:309f3cbb242242718db444b03c3710fa317ea62b654fb490e943de31e34d021d"
	stdBuild = "std/BUILD.bazel"
	stdLib   = "std/src/lib.rt"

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
		"other/BUILD.bazel":        library(`name = "other"`),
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

func TestPackageOfOneLibraryIsUnchanged(t *testing.T) {
	t.Parallel()

	dir := files(t, map[string]string{
		"BUILD.bazel": rulesLoad + `rattle_library(name = "sha1", unproved = ["extra"])
rattle_test(name = "sha1_test", crate = ":sha1")
`,
		"src/lib.rt":                    source + "mod extra;\nmod two;\n",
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
		"core" + safe:            stateProved,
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
		"src/lib.rt":     renamed("root") + "mod a;\nmod b;\nmod c;\n",
		"src/a.rt":       "mod under;\n" + renamed("whole"),
		"src/a/under.rt": renamed("below"),
		"src/b.rt":       renamed("holds_inline"),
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
	delete(cases, "dep unproved")
	cases["two in one folder"] = map[string]string{
		libPath: libBuild + `rattle_library(name = "csv2")`,
	}

	for name, change := range cases {
		_, err := claims.Package(workspace(t, change))
		if !errors.Is(err, claims.ErrRefused) {
			t.Errorf("%s: %v", name, err)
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
