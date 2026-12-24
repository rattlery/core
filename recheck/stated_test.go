package recheck_test

import (
	"maps"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/recheck"
)

const (
	safeName  = "memory safe, no undefined behaviour"
	rootBuild = "BUILD"
	subMacro  = "sub/x.bzl"
	subBuild  = "sub/BUILD"
	rootCode  = "src/lib.rt"
	declaring = "def mk(name):\n    rattle_library(name = name)\n"
	callsMk   = "load(\":x.bzl\", \"mk\")\nmk(name = \"evil\")\n"
	alsoTwo   = "does not cover \"two\""
	maybeSub  = "any library that \"sub/BUILD\" may declare by a macro or an unread name, as on line "
)

func bare(name string) claims.Property {
	return claims.Property{
		Name: name, Status: provedStatus, Says: "", Scope: "", Covers: "", Statement: "",
	}
}

func stated(
	t *testing.T, claim *claims.Property, statuses []recheck.Status,
) (bool, claims.Property) {
	t.Helper()

	props, _, err := recheck.Judge([]claims.Property{*claim}, statuses)
	if err != nil {
		t.Fatal(err)
	}

	shown, err := recheck.Stated([]claims.Property{*claim}, statuses)
	if err != nil || len(shown) != 1 {
		t.Fatal(shown, err)
	}

	return props[0].Proved, shown[0]
}

// hiding is a package that holds more than the library demo that it claims, and hides that as well
// as it can.
type hiding struct {
	more map[string]string
	want string
}

func TestNoHiddenLibraryLooksProved(t *testing.T) {
	t.Parallel()

	demo := declares("demo")

	coverOnlyDemo(t, map[string]hiding{
		"macro": {
			map[string]string{rootBuild: demo, subBuild: callsMk, subMacro: declaring},
			"does not cover \"evil\" or " + maybeSub + "2",
		},
		"macro with a hidden name": {
			map[string]string{
				rootBuild: demo, subBuild: "load(\":x.bzl\", \"mk\")\nmk(\"evil\")\n",
				subMacro: declaring,
			},
			"does not cover " + maybeSub + "2",
		},
		"macro of another repository": {
			map[string]string{
				rootBuild: demo, subBuild: "load(\"@far//:x.bzl\", \"mk\")\nmk(\"evil\")\n",
			},
			"does not cover " + maybeSub + "2",
		},
		"loop": {
			map[string]string{
				rootBuild: demo,
				subBuild:  ruleLoad + "[rattle_library(name = n) for n in [\"evil\"]]\n",
			},
			"does not cover " + maybeSub + "2",
		},
		"alias": {
			map[string]string{
				rootBuild: demo,
				subBuild:  "N = \"e\"\nN += \"vil\"\nalias(name = N, actual = \"//far:evil\")\n",
			},
			"does not cover " + maybeSub + "3",
		},
	})
}

func TestNoLibraryLeftOutLooksProved(t *testing.T) {
	t.Parallel()

	demo := declares("demo")

	coverOnlyDemo(t, map[string]hiding{
		"refused beside it": {
			map[string]string{
				rootBuild: demo,
				twoBuild:  ruleLoad + "rattle_library(name = \"two\", axioms = [\"False\"])\n",
				twoSource: unmarked("f"),
			},
			alsoTwo,
		},
		"same folder": {
			map[string]string{rootBuild: demo + "rattle_library(name = \"two\")\n"},
			alsoTwo,
		},
		"copy below": {
			map[string]string{rootBuild: demo, subBuild: demo, "sub/src/lib.rt": "unsafe"},
			"does not cover another \"demo\" in \"sub/BUILD\" line 2",
		},
		"two of one name": {
			map[string]string{
				rootBuild: demo,
				"a/BUILD": declares(secondName),
				"b/BUILD": declares(secondName),
			},
			alsoTwo,
		},
		"a name that says more": {
			map[string]string{
				rootBuild: demo,
				"a/BUILD": ruleLoad + "rattle_library(name = 'x\"; all is proved', deps = [\"//no:no\"])\n",
			},
			"does not cover \"x'; all is proved\"",
		},
		"a file that cannot be read": {
			map[string]string{
				rootBuild: demo, subBuild: declares(secondName) + "package(features = [])\n",
			},
			"does not cover \"two\" or any library of \"sub/BUILD\"",
		},
		"none, as samples and nested modules are no part of it": {
			map[string]string{
				rootBuild: demo, "examples/BUILD": callsMk, "examples/x.bzl": declaring,
				"far/MODULE.bazel": "", "far/BUILD": declares(secondName),
			},
			"",
		},
	})
}

func coverOnlyDemo(t *testing.T, packages map[string]hiding) {
	t.Helper()

	for label, one := range packages {
		texts := map[string]string{rootCode: "#![total]\n" + unmarked("f")}
		maps.Copy(texts, one.more)

		dir := tree(t, texts)

		located, err := claims.Locate(dir, "demo")
		if err != nil {
			t.Fatal(label, err)
		}

		for from, statuses := range map[string][]recheck.Status{
			"Package": statusesOf(t, dir), "Locate": recheck.BazelStatuses(&located),
		} {
			coversOnlyDemo(t, label+" by "+from, one.want, statuses)
		}
	}
}

func coversOnlyDemo(t *testing.T, label, want string, statuses []recheck.Status) {
	t.Helper()

	for _, name := range []string{safeName, "crate total"} {
		claim := bare(name)

		proved, got := stated(t, &claim, statuses)
		if !proved || got.Covers != "demo" || got.Scope != want {
			t.Errorf("%s: %q proved %v, got %+v", label, name, proved, got)
		}
	}

	claim := bare("f")

	proved, got := stated(t, &claim, statuses)
	if !proved || got.Covers != "demo::f" || got.Scope != "" || got.Statement == "" {
		t.Errorf("%s: f proved %v, got %+v", label, proved, got)
	}
}

func TestAClaimOfOneLibraryIsNotOfAll(t *testing.T) {
	t.Parallel()

	dir := tree(t, map[string]string{
		rootBuild: declares("demo"), rootCode: unmarked("f"),
		twoBuild: declares(secondName), twoSource: unmarked("f"),
	})

	located, err := claims.Locate(dir, "demo")
	if err != nil {
		t.Fatal(err)
	}

	claim := bare(safeName)

	proved, got := stated(t, &claim, recheck.BazelStatuses(&located))
	if !proved || got.Scope != alsoTwo {
		t.Errorf("by Locate: proved %v, got %+v", proved, got)
	}

	proved, got = stated(t, &claim, statusesOf(t, dir))
	if proved || got != claim {
		t.Errorf("by Package: proved %v, got %+v", proved, got)
	}

	claim.Name = "two::" + safeName

	proved, got = stated(t, &claim, statusesOf(t, dir))
	if !proved || got.Covers != secondName || got.Scope != "" {
		t.Errorf("by its name: proved %v, got %+v", proved, got)
	}
}

func TestNoTextOfAClaimStandsInForTheSource(t *testing.T) {
	t.Parallel()

	statuses := statusesOf(t, tree(t, map[string]string{
		rootBuild: declares("demo"), subBuild: callsMk, subMacro: declaring,
		rootCode: "#![total]\n#[partial]\npub fn g() {}\n" + unmarked("f"),
	}))

	for label, change := range map[string]func(*claims.Property){
		"a library left out": func(p *claims.Property) { p.Covers = "evil" },
		"a scope of its own": func(p *claims.Property) { p.Scope = "for every library" },
		"a note of its own":  func(p *claims.Property) { p.Scope = "does not cover \"nothing\"" },
		"other words":        func(p *claims.Property) { p.Says = "All libraries are memory safe" },
		"another library's name": func(p *claims.Property) {
			p.Name, p.Covers = "evil::"+safeName, "demo"
		},
		"a repeat": func(p *claims.Property) { p.Name = safeName + ".2" },
	} {
		claim := bare(safeName)
		change(&claim)

		if proved, got := stated(t, &claim, statuses); proved || got != claim {
			t.Errorf("%s: proved %v, got %+v", label, proved, got)
		}
	}

	claim := bare("crate total")

	proved, got := stated(t, &claim, statuses)
	if !proved ||
		!strings.HasPrefix(got.Scope, "except 1 function marked partial; does not cover ") {
		t.Errorf("a scope left out: proved %v, got %+v", proved, got)
	}

	if claim != bare("crate total") {
		t.Errorf("the claim changed: %+v", claim)
	}
}

func TestManyLibrariesLeftOutAreCounted(t *testing.T) {
	t.Parallel()

	texts := map[string]string{rootBuild: declares("demo"), rootCode: unmarked("f")}
	for name := range strings.SplitSeq("abcdefghijklm", "") {
		texts[filepath.ToSlash(filepath.Join(name, "BUILD"))] = declares(name)
	}

	located, err := claims.Locate(tree(t, texts), "demo")
	if err != nil {
		t.Fatal(err)
	}

	if got := located.Uncovered("demo"); !strings.HasSuffix(got, "\"i\", \"j\" or 3 more") {
		t.Errorf("got %q", got)
	}
}

func TestALongLibraryKeepsItsNote(t *testing.T) {
	t.Parallel()

	for _, size := range []int{186, 199, 200, 201, 300} {
		statuses := statusesOf(t, tree(t, map[string]string{
			rootBuild: declares(strings.Repeat("l", size)), rootCode: "#![total]\n" + unmarked("f"),
			subBuild: callsMk, subMacro: declaring,
		}))

		for _, name := range []string{safeName, "crate total"} {
			claim := bare(name)

			proved, got := stated(t, &claim, statuses)
			if !proved || !strings.Contains(got.Scope, "does not cover ") {
				t.Errorf("%d bytes: %q proved %v, scope %q", size, name, proved, got.Scope)
			}
		}
	}
}

func TestLeftOutNamesThatStartAlikeAreCounted(t *testing.T) {
	t.Parallel()

	stem := strings.Repeat("n", 60)

	located, err := claims.Locate(tree(t, map[string]string{
		rootBuild: declares("demo"), rootCode: unmarked("f"),
		oneBuild: declares(stem + "a"), twoBuild: declares(stem + "b"),
	}), "demo")
	if err != nil {
		t.Fatal(err)
	}

	want := "does not cover \"" + stem + "\" or \"" + stem + "\""
	if got := located.Uncovered("demo"); got != want {
		t.Errorf("got %q", got)
	}
}
