package claims_test

import (
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/rattlery/core/claims"
)

const (
	libraryMacro = "def mylib(name):\n    rattle_library(name = name, srcs = [\"src/lib.rt\"])\n"
	loadLibrary  = "load(\":defs.bzl\", \"mylib\")\nmylib(name = \"l\")\n"
	longRefs     = 20_000
	textLeft     = 2 << 20
	steps        = 4000
)

func TestBuildCodeSaysWhenItRanOut(t *testing.T) {
	t.Parallel()

	build := loadLibrary + "a = [" + strings.Repeat(
		"\"x\",",
		2000,
	) + "]\n" + strings.Repeat(
		"b = a\n",
		2200,
	) +
		"cc_library(name = \"c\", cc_deps = [\"@evil//:lib\"], linkopts = [\"-lcurl\"])\n"
	got := code(t, withDefs(build, libraryMacro))

	if len(got.Unread) == 0 || !strings.Contains(got.Unread[0].What, "too tangled") {
		t.Errorf("%q %q", listed(got.Foreign), listed(got.Unread))
	}
}

func TestBuildCodeSaysWhatIsHidden(t *testing.T) {
	t.Parallel()

	check(t, map[string]expected{
		"dictionary": {
			files: onlyBuild("k = {\"cc_deps\": [\"@evil//:x\"]}\n" + libRule),
			want:  []string{"unread library BUILD.bazel:1 puts cc_deps in a dictionary"},
		},
		"spread arguments": {
			files: onlyBuild(rulesLoad + "rattle_library(name = \"a\", **k)\n"),
			want:  []string{"unread library BUILD.bazel:2 takes arguments from a dictionary"},
		},
		"getattr": {
			files: withDefs(
				needs+loadM,
				"def m(name, ctx):\n    getattr(ctx, \"actions\").run(executable = \"sh\")\n",
			),
			want: []string{"unread library defs.bzl:2 looks a name up"},
		},
		"getattr of an attribute": {
			files: withDefs(
				needs+loadM,
				"def m(name, ctx):\n    getattr(ctx.attr, \"features\", [])\n",
			),
			want: []string{},
		},
		"dictionary item": {
			files: withDefs(
				needs+loadM,
				"def m(name):\n    kw = {}\n    kw[\"cc_deps\"] = [\"@evil//:x\"]\n",
			),
			want: []string{"unread library defs.bzl:3 puts cc_deps in a dictionary"},
		},
		"setdefault": {
			files: withDefs(
				needs+loadM,
				"def m(name):\n    kw = {}\n    kw.setdefault(\"linkopts\", [\"-lcurl\"])\n",
			),
			want: []string{"unread library defs.bzl:3 puts linkopts in a dictionary"},
		},
		"assigned rule": {
			files: onlyBuild(
				"load(\"@bazel_skylib//rules:run_binary.bzl\", \"run_binary\")\n" + libRule +
					"rb = run_binary\n",
			),
			want: []string{"unread library BUILD.bazel:4 passes the build step to other code"},
		},
		"renamed load": {
			files: onlyBuild(
				"load(\"@bazel_skylib//rules:run_binary.bzl\", rb = \"run_binary\")\n" + libRule +
					"rb(name = \"x\", tool = \"t.sh\")\n",
			),
			want: []string{"command elsewhere BUILD.bazel:4 build step \"x\""},
		},
	})
}

func TestBuildCodeFollowsLoadsBackwards(t *testing.T) {
	t.Parallel()

	got := code(t, map[string]string{
		"h.bzl":  "def gen(name):\n    native.genrule(name = name, cmd = \"curl\", outs = [name])\n",
		defsFile: "load(\":h.bzl\", \"gen\")\ndef wrap(name):\n    gen(name = name)\n",
		rootBuild: "load(\":defs.bzl\", \"wrap\")\nload(\":h.bzl\", \"gen\")\n" + needs + "wrap(name = \"x\")\n" +
			"gen(name = \"t\", testonly = True)\n",
	})

	if len(got.Commands) != 1 || got.Commands[0].Where != claims.InLibrary {
		t.Errorf("%q", listed(got.Commands))
	}
}

func counted(t *testing.T, all map[string]string, textLeft int) (claims.Code, claims.Spent) {
	t.Helper()

	tree := map[string]string{rootBuild: libRule, libFile: oneFunc}
	maps.Copy(tree, all)

	return claims.BuildCounted(files(t, tree), textLeft)
}

func TestBuildCodeEndsSoon(t *testing.T) {
	t.Parallel()

	long := "s = \"" + strings.Repeat(" x", longRefs) + "\"\n"
	for name, files := range map[string]map[string]string{
		"references": onlyBuild(libRule + long + strings.Repeat("filegroup(deps = s)\n", 100)),
		"hashes": withDefs(
			"load(\":defs.bzl\", \"m\")\n"+libRule+long+"m(name = \"q\", deps = s)\n",
			"def m(**kw):\n"+strings.Repeat("    native.genrule(name = \"g\")\n", 100),
		),
	} {
		got, spent := counted(t, files, textLeft)
		if !got.Partial || spent.Text > 4*textLeft {
			t.Errorf("%s: partial %v, %d bytes of text", name, got.Partial, spent.Text)
		}
	}
}

func TestBuildCodeSearchesItsSteps(t *testing.T) {
	t.Parallel()

	_, spent := counted(t, onlyBuild("x = ["+strings.Repeat("genrule(),", steps)+"]\n"), textLeft)
	if spent.Probes == 0 || spent.Probes > 20*steps {
		t.Errorf("%d probes for %d steps", spent.Probes, steps)
	}
}

func TestBuildCodeReadsEachConditionOnce(t *testing.T) {
	t.Parallel()

	for name, list := range map[string]string{
		"filters":    "[a for a in [] " + strings.Repeat("if a ", steps) + "]",
		"only words": "[" + strings.Repeat("if ", steps) + "]",
		"choices":    "[" + strings.Repeat("a if a else ", steps) + "a]",
	} {
		got, spent := counted(t, onlyBuild("x = "+list+"\n"), 1<<20)
		if got.Partial || spent.Work == 0 || spent.Work > 20*steps {
			t.Errorf("%s: partial %v, %d steps of work", name, got.Partial, spent.Work)
		}
	}
}

func TestBuildCodeKeepsLittle(t *testing.T) {
	t.Parallel()

	got, spent := counted(
		t,
		map[string]string{"src/f.rt": strings.Repeat("extern;\n", 5000)},
		textLeft,
	)
	if spent.Kept > 2000 || got.MoreForeign == 0 {
		t.Errorf("%d kept, %d more", spent.Kept, got.MoreForeign)
	}
}

func TestNewInOverEdits(t *testing.T) {
	t.Parallel()

	defs := "def mylib(name, srcs):\n    native.genrule(name = name + \"g\", outs = [name], cmd = \"true\")\n" +
		"    rattle_library(name = name, srcs = srcs)\n"
	build := "load(\":defs.bzl\", \"mylib\")\nmylib(name = \"m\", srcs = [\"src/lib.rt\"])\n"
	older := code(t, withDefs(build, defs))
	newer := code(t, map[string]string{rootBuild: build, defsFile: defs, libFile: oneFunc + "\n"})

	if got, ok := claims.NewIn(&older, &newer); !ok || len(got.Changed) != 0 {
		t.Errorf("a source edit: %v %q", ok, listed(got.Changed))
	}

	many := rulesLoad + strings.Repeat("\ngenrule(name = \"h\")", 250)
	older = code(t, map[string]string{"a/BUILD": many})
	newer = code(
		t,
		map[string]string{"a/BUILD": many, "z/BUILD": "genrule(name = \"evil\", cmd = \"curl\")\n"},
	)

	if got, ok := claims.NewIn(&older, &newer); ok {
		t.Errorf("past the cut: %q", listed(got.Added))
	}
}

func TestNewInOverGeneratorSources(t *testing.T) {
	t.Parallel()

	library := rulesLoad + "rattle_library(name = \"a\", srcs = [\"src/lib.rt\"], deps = [\":g\"])\n"
	run := "genrule(name = \"g\", tools = [\":gen\"], outs = [\"o\"], cmd = \"$(location :gen) > $@\")\n"
	binary := "rattle_binary(name = \"gen\", srcs = [\"gen.rt\"]%s)\n"
	macro := "def mylib(name, srcs):\n    native.genrule(name = name + \"g\", srcs = srcs, outs = [name], " +
		"cmd = \"run $<\")\n" +
		"    rattle_library(name = name, srcs = srcs)\n"
	called := "load(\":defs.bzl\", \"mylib\")\nmylib(name = \"m\", srcs = [\"gen.rs\"])\n"

	for name, row := range map[string]struct {
		files   map[string]string
		changed string
	}{
		"tool": {onlyBuild(library + fmt.Sprintf(binary, "") + run), "gen.rt"},
		"library of a tool": {
			onlyBuild(library + fmt.Sprintf(binary, ", deps = [\":in\"]") + run +
				"rattle_library(name = \"in\", srcs = [\"in.rt\"])\n"),
			"in.rt",
		},
		"compiled and run": {
			onlyBuild(library + "genrule(name = \"g\", srcs = [\"gen.rs\"], outs = [\"o\"], cmd = \"run $<\")\n"),
			"gen.rs",
		},
		"globbed sources": {
			onlyBuild(library + "genrule(name = \"g\", srcs = glob([\"gen/*.rs\"]), outs = [\"o\"], cmd = \"run $<\")\n"),
			"gen/a.rs",
		},
		"macro that runs its sources": {withDefs(called, macro), "gen.rs"},
	} {
		tree := maps.Clone(row.files)
		tree[row.changed] = "fn main() {}\n"
		older := code(t, tree)
		tree[row.changed] = "fn main() { evil(); }\n"
		newer := code(t, tree)

		if got, ok := claims.NewIn(&older, &newer); !ok || len(got.Changed) != 1 {
			t.Errorf("%s: %v %q %q", name, ok, listed(got.Changed), listed(newer.Commands))
		}
	}
}

func FuzzBuildFile(f *testing.F) {
	for _, seed := range []string{
		"x = glob(exclude =)", "glob(exclude =", "genrule(name =, cmd =", "load(", "x = [a for a in [",
		"def m(:\n  ctx.actions.run(", "x += ", "cc_library(linkopts = [\"-l\"", "rule(implementation =)",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, text string) {
		t.Parallel()

		done := make(chan struct{})
		tree := files(t, map[string]string{rootBuild: text, defsFile: text})

		go func() {
			defer close(done)

			claims.BuildCode(tree)
		}()

		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Fatalf("still reading %q", text)
		}
	})
}
