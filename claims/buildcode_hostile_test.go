package claims_test

import (
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rattlery/core/claims"
)

const (
	libraryMacro = "def mylib(name):\n    rattle_library(name = name, srcs = [\"src/lib.rt\"])\n"
	loadLibrary  = "load(\":defs.bzl\", \"mylib\")\nmylib(name = \"l\")\n"
	longRefs     = 400_000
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
		"renamed load": {
			files: onlyBuild(
				"load(\"@bazel_skylib//rules:run_binary.bzl\", rb = \"run_binary\")\n" + libRule +
					"rb(name = \"x\", tool = \"t.sh\")\n",
			),
			want: []string{"command elsewhere BUILD.bazel:4 rb \"x\""},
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

func TestBuildCodeEndsSoon(t *testing.T) {
	t.Parallel()

	long := "s = \"" + strings.Repeat(" x", longRefs) + "\"\n"
	for name, files := range map[string]map[string]string{
		"references": onlyBuild(libRule + long + strings.Repeat("filegroup(deps = s)\n", 500)),
		"hashes": withDefs(
			"load(\":defs.bzl\", \"m\")\n"+libRule+long+"m(name = \"q\", deps = s)\n",
			"def m(**kw):\n"+strings.Repeat("    native.genrule(name = \"g\")\n", 300),
		),
		"one statement": onlyBuild("x = [" + strings.Repeat("genrule(),", 40_000) + "]\n"),
	} {
		start := time.Now()

		code(t, files)

		if took := time.Since(start); took > 20*time.Second {
			t.Errorf("%s: %s", name, took)
		}
	}
}

//nolint:paralleltest // it counts what the whole process allocates
func TestBuildCodeKeepsLittle(t *testing.T) {
	tree := map[string]string{}
	for idx := range 2 {
		tree["src/f"+strconv.Itoa(idx)+".rt"] = strings.Repeat("extern;\n", 500_000)
	}

	var before, after runtime.MemStats

	runtime.ReadMemStats(&before)

	got := code(t, tree)

	runtime.ReadMemStats(&after)

	allocated := (after.TotalAlloc - before.TotalAlloc) >> 20
	t.Log(allocated, "MB")

	if allocated > 250 || got.MoreForeign == 0 {
		t.Errorf("%d MB, %d more", allocated, got.MoreForeign)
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
