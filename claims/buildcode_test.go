package claims_test

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/internal/bounds"
)

const (
	thirdLine = "command library BUILD.bazel:3"
	cFile     = "src/c.c"
	libRule   = rulesLoad + "rattle_library(name = \"a\")\n"
	needs     = rulesLoad + "rattle_library(name = \"a\", deps = [\":x\"])\n"
	genX      = "genrule(name = \"x\", outs = [\"x.txt\"], cmd = \"touch $@\")\n"
	defsFile  = "defs.bzl"
	loadM     = "load(\":defs.bzl\", \"m\")\nm(name = \"x\")\n"
	ownRule   = "def _impl(ctx):\n    ctx.actions.run_shell(command = \"true\"%s)\n\n" +
		"strip = rule(implementation = _impl)\n"
	externC   = "extern \"C\" {\n    fn getpid() -> i32;\n}\n"
	stripLoad = "load(\":defs.bzl\", \"strip\")\n"
)

// code reads the files as one package, beside a library and its source when they have none.
func code(t *testing.T, all map[string]string) claims.Code {
	t.Helper()

	tree := map[string]string{rootBuild: libRule, libFile: oneFunc}
	maps.Copy(tree, all)

	return claims.BuildCode(files(t, tree))
}

func listed(hits []claims.Hit) []string {
	out := make([]string, 0, len(hits))
	for idx := range hits {
		out = append(
			out,
			hits[idx].Where+" "+hits[idx].File+":"+strconv.Itoa(hits[idx].Line)+" "+hits[idx].What,
		)
	}

	return out
}

type expected struct {
	files map[string]string
	// want starts each hit in turn: commands, then other code, then what was not read.
	want []string
}

func kinds(got *claims.Code) []string {
	var out []string

	for kind, hits := range map[string][]claims.Hit{
		"command ": got.Commands, "foreign ": got.Foreign, "unread ": got.Unread,
	} {
		for _, line := range listed(hits) {
			out = append(out, kind+line)
		}
	}

	slices.SortStableFunc(out, func(a, b string) int {
		first, _, _ := strings.Cut(a, " ")
		second, _, _ := strings.Cut(b, " ")

		return strings.Compare(first, second)
	})

	return out
}

func check(t *testing.T, rows map[string]expected) {
	t.Helper()

	for name, row := range rows {
		got := code(t, row.files)
		if all := kinds(&got); !slices.EqualFunc(all, row.want, strings.HasPrefix) {
			t.Errorf("%s: %q", name, all)
		}
	}
}

func onlyBuild(text string) map[string]string { return map[string]string{rootBuild: text} }

func withDefs(text, defs string) map[string]string {
	return map[string]string{rootBuild: text, defsFile: defs}
}

func TestBuildCodeFindsCommands(t *testing.T) {
	t.Parallel()

	check(t, map[string]expected{
		"1 genrule": {
			files: onlyBuild(needs + genX),
			want:  []string{"command library BUILD.bazel:3 genrule \"x\" runs \"touch $@\""},
		},
		"2 genrule in a macro": {
			files: withDefs(
				needs+loadM,
				"def m(name):\n    native.genrule(name = name, outs = [\"x.txt\"], cmd = \"true\")\n",
			),
			want: []string{"command library defs.bzl:2 macro \"m\""},
		},
		"3 native and renamed": {
			files: withDefs(
				needs+loadM,
				"g = native.genrule\n\ndef m(name):\n    g(name = name)\n",
			),
			want: []string{"command library defs.bzl:1"},
		},
		"3 computed": {
			files: withDefs(
				needs+loadM, "def m(name):\n    getattr(native, \"gen\" + \"rule\")(name = name)\n",
			),
			want: []string{"unread library defs.bzl:2 hands native on"},
		},
		"4 own rule": {
			files: withDefs(
				needs+stripLoad+"strip(name = \"x\")\n",
				strings.Replace(ownRule, "%s", "", 1),
			),
			want: []string{"command library defs.bzl:2 its own rule \"strip\" runs a command"},
		},
		"4 renamed actions": {
			files: withDefs(
				needs+loadM, "def m(ctx):\n    a = ctx.actions\n    a.run(executable = \"x\")\n",
			),
			want: []string{"unread library defs.bzl:2 hands actions on"},
		},
	})
}

func TestBuildCodeTellsWhereCommandsStand(t *testing.T) {
	t.Parallel()

	check(t, map[string]expected{
		"20 tests": {
			files: onlyBuild(
				libRule + "rattle_test(name = \"t\")\nsh_test(name = \"s\", srcs = [\"s.sh\"])\n" +
					"genrule(name = \"g\", testonly = True, outs = [\"g.txt\"], cmd = \"true\")\n",
			),
			want: []string{"command elsewhere BUILD.bazel:5 genrule \"g\""},
		},
		"11 testonly a library names": {
			files: onlyBuild(needs +
				"genrule(name = \"x\", testonly = True, outs = [\"x.txt\"], cmd = \"true\")\n"),
			want: []string{thirdLine},
		},
		"elsewhere": {
			files: onlyBuild(libRule + genX),
			want:  []string{"command elsewhere BUILD.bazel:3"},
		},
		"no library at all": {
			files: onlyBuild(genX),
			want:  []string{"command library BUILD.bazel:1"},
		},
		"10 code under tests": {
			files: map[string]string{
				rootBuild:       rulesLoad + "rattle_library(name = \"a\", deps = [\"//tests/h:x\"])\n",
				"tests/h/BUILD": genX,
			},
			want: []string{"command library tests/h/BUILD:1"},
		},
		"label nobody can follow": {
			files: onlyBuild(
				rulesLoad + "rattle_library(name = \"a\", deps = [\":gone\"])\n" + genX,
			),
			want: []string{thirdLine},
		},
	})
}

func TestBuildCodeFollowsLabels(t *testing.T) {
	t.Parallel()

	check(t, map[string]expected{
		"load from the top": {
			files: withDefs(
				needs+"load(\"//:defs.bzl\", \"m\")\nm(name = \"x\")\n",
				"def m(name):\n    native.genrule(name = name)\n",
			),
			want: []string{"command library defs.bzl:2"},
		},
		"a module in a folder": {
			files: map[string]string{
				"sub/MODULE.bazel":   "",
				"sub/BUILD":          "load(\"//bazel:defs.bzl\", \"m\")\nm(name = \"x\")\n",
				"sub/bazel/defs.bzl": "def m(name):\n    native.genrule(name = name)\n",
			},
			want: []string{"command elsewhere sub/bazel/defs.bzl:2"},
		},
		"13 library made by a macro": {
			files: withDefs(
				loadM+genX,
				rulesLoad+"def m(name):\n    rattle_library(name = name)\n",
			),
			want: []string{thirdLine},
		},
	})
}

func TestBuildCodeShowsTags(t *testing.T) {
	t.Parallel()

	for name, row := range map[string]map[string]string{
		"genrule": onlyBuild(needs + "genrule(name = \"x\", outs = [\"x.txt\"], cmd = \"true\", " +
			"tags = [\"no-sandbox\", \"manual\", \"requires-network\"])\n"),
		"own rule": withDefs(needs+stripLoad+"strip(name = \"x\")\n", strings.Replace(ownRule, "%s",
			", execution_requirements = {\"no-sandbox\": \"1\", \"requires-network\": \"1\"}", 1)),
	} {
		got := code(t, row)
		if len(got.Commands) != 1 ||
			!slices.Equal(got.Commands[0].Tags, []string{"no-sandbox", "requires-network"}) {
			t.Errorf("5 %s: %+v", name, got.Commands)
		}
	}
}

func TestBuildCodeFindsOtherCode(t *testing.T) {
	t.Parallel()

	check(t, map[string]expected{
		"6 extern": {
			files: map[string]string{libFile: "// one\n" + externC},
			want:  []string{"foreign library src/lib.rt:2 an extern block"},
		},
		"6 extern by a macro": {
			files: map[string]string{libFile: "m!(extern \"C\" {});\n"},
			want:  []string{"foreign library src/lib.rt:1 an extern block"},
		},
		"7 linkopts": {
			files: onlyBuild(libRule + "rattle_binary(name = \"b\", linkopts = [\"-lcurl\"])\n"),
			want:  []string{"foreign elsewhere BUILD.bazel:3 links the library \"curl\""},
		},
		"7 linkopts of a library": {
			files: onlyBuild(
				rulesLoad + "L = [\"-lcurl\"]\nrattle_library(name = \"a\", linkopts = L)\n",
			),
			want: []string{"foreign library BUILD.bazel:3 links the library \"curl\""},
		},
		"8 C file": {
			files: map[string]string{cFile: "__attribute__((constructor)) void f(void) {}\n"},
			want:  []string{"foreign library src/c.c:0 C"},
		},
		"9 compiled file": {
			files: map[string]string{"data.txt": "\x7fELF\x02\x01"},
			want:  []string{"foreign elsewhere data.txt:0 a compiled Linux file"},
		},
		"12 cfg that is always met": {
			files: map[string]string{
				libFile: "#[cfg(any(test, not(test)))]\n" + externC + "#[cfg(test)]\n" + externC,
			},
			want: []string{"foreign library src/lib.rt:2 an extern block"},
		},
	})
}

func TestBuildCodeLeavesWhatIsNoCode(t *testing.T) {
	t.Parallel()

	check(t, map[string]expected{
		"cc_deps": {
			files: onlyBuild(rulesLoad + "rattle_library(name = \"a\", cc_deps = [\"@z//:z\"])\n"),
			want:  []string{"foreign library BUILD.bazel:2 cc_deps links"},
		},
		"18 empty lists": {
			files: onlyBuild(rulesLoad + "N = []\n" +
				"rattle_library(name = \"a\", cc_deps = [], rust_deps = N)\n"), want: nil,
		},
		"19 only words": {
			files: map[string]string{
				rootBuild:   libRule + "# genrule(name = \"x\")\nexports_files([\"genrule\", \"run_shell\"])\n",
				libFile:     "// extern \"C\" { fn f(); }\nconst S: &str = \"extern\";\n" + oneFunc,
				"README.md": "genrule extern run_shell",
			}, want: nil,
		},
		"21 build.rt and build.rs": {
			files: map[string]string{
				libFile:        "mod build;\n" + oneFunc,
				"src/build.rt": oneFunc,
				"build.rs":     externC,
			}, want: nil,
		},
		"22 module and rc files": {
			files: map[string]string{
				workspaceFile: "x = use_extension(\"//:e.bzl\", \"e\")\nhttp_archive(name = \"z\")\n",
				".bazelrc":    "build --genrule_strategy=local\n",
			}, want: nil,
		},
		"23 names used while running": {
			files: map[string]string{
				libFile: "use std::net::Ipv4Addr;\nfn f() { std::process::exit(std::process::id()) }\n",
			}, want: nil,
		},
	})
}

func TestBuildCodeSaysWhatItCannotRead(t *testing.T) {
	t.Parallel()

	check(t, map[string]expected{
		"14 srcs from a call": {
			files: onlyBuild(rulesLoad + "rattle_library(name = \"a\", srcs = make())\n"),
			want:  []string{"unread library BUILD.bazel:2 a list built by a function"},
		},
		"14 string without end": {
			files: map[string]string{"gen/BUILD": "x = \"\n"},
			want:  []string{"unread library gen/BUILD:1 a string does not end"},
		},
		"14 bracket without end": {
			files: map[string]string{"gen/BUILD": "filegroup(name = [\n"},
			want:  []string{"unread library gen/BUILD:1 its brackets do not pair up"},
		},
		"15 include": {
			files: map[string]string{
				libFile:        "include!(\"part.txt\");\n#[path = \"other.txt\"]\nmod m;\n",
				"src/part.txt": "", "src/other.txt": "",
			},
			want: []string{
				"unread library src/lib.rt:1 brings in \"part.txt\"",
				"unread library src/lib.rt:2 brings in \"other.txt\"",
			},
		},
		"16 written while building": {
			files: onlyBuild(rulesLoad + "rattle_library(name = \"a\", srcs = [\":x\"])\n" +
				"genrule(name = \"x\", outs = [\"g.rt\"], cmd = \"true\")\n"),
			want: []string{
				thirdLine,
				"unread library BUILD.bazel:3 writes \"g.rt\" while building",
			},
		},
		"load from outside": {
			files: onlyBuild("load(\"@other//:x.bzl\", \"y\")\n" + libRule),
			want:  []string{"unread library BUILD.bazel:1 loads \"@other//:x.bzl\""},
		},
		"load that is missing": {
			files: onlyBuild("load(\":x.bzl\", \"y\")\n" + libRule),
			want:  []string{"unread library BUILD.bazel:1 loads \":x.bzl\", which was not read"},
		},
	})
}

func globList(count int) string {
	out := make([]string, count)
	for idx := range out {
		out[idx] = "\"*" + strconv.Itoa(idx) + "\""
	}

	return strings.Join(out, ",")
}

func nestedCalls(count int) string {
	return "def m():\n    " + strings.Repeat(
		"ctx.actions.run_shell(",
		count,
	) + strings.Repeat(
		")",
		count,
	)
}

func TestBuildCodeEndsOnHostileFiles(t *testing.T) {
	t.Parallel()

	for name, row := range map[string]struct {
		files map[string]string
		want  string
	}{
		"huge":             {map[string]string{macroFile: strings.Repeat("x = 1\n", 1<<18)}, "too large to read"},
		"endless brackets": {map[string]string{macroFile: strings.Repeat("[", 200_000)}, "do not pair up"},
		"calls in calls":   {map[string]string{macroFile: nestedCalls(20_000)}, ""},
		"extern blocks":    {map[string]string{libFile: strings.Repeat(externC, 50_000)}, ""},
		"UTF-8":            {map[string]string{libFile: "fn f() {} // \xff\xfe\n"}, "not UTF-8"},
		"globs": {onlyBuild(libRule + strings.Repeat("genrule(name = \"x\", srcs = [\"*a\"])\n", 2000) +
			"filegroup(name = \"y\", srcs = [" + globList(5000) + "])\n"), ""},
	} {
		start := time.Now()
		got := code(t, row.files)

		if took := time.Since(start); took > 30*time.Second {
			t.Errorf("17 %s took %v", name, took)
		}

		if row.want != "" && !slices.ContainsFunc(got.Unread, func(hit claims.Hit) bool {
			return strings.Contains(hit.What, row.want)
		}) {
			t.Errorf("17 %s: %q", name, listed(got.Unread))
		}

		if len(got.Commands) > claims.MaxHits {
			t.Errorf("17 %s: %d commands", name, len(got.Commands))
		}
	}
}

func TestBuildCodeFollowsNoLink(t *testing.T) {
	t.Parallel()

	outside := files(t, map[string]string{"secret.rt": externC})
	dir := files(t, map[string]string{rootBuild: libRule, libFile: oneFunc})

	err := os.Symlink(filepath.Join(outside, "secret.rt"), filepath.Join(dir, "src", "out.rt"))
	if err != nil {
		t.Skip("this system gives no symbolic links:", err)
	}

	got := claims.BuildCode(dir)
	if len(got.Foreign) != 0 || len(got.Unread) != 1 || got.Unread[0].File != "src/out.rt" {
		t.Errorf("17: %q %q", listed(got.Foreign), listed(got.Unread))
	}
}

func TestBuildCodeCutsAndCleans(t *testing.T) {
	t.Parallel()

	long := "\x1b[31m<b>\xe2\x80\xae" + strings.Repeat("n", 500)
	got := code(t, onlyBuild(needs+"genrule(name = \""+long+"\", cmd = \""+long+"\")\n"))

	if len(got.Commands) != 1 {
		t.Fatalf("%q", listed(got.Commands))
	}

	for _, text := range []string{got.Commands[0].What, got.Commands[0].Step} {
		if len(text) > 200 || strings.ContainsAny(text, "\x1b\n") ||
			strings.Contains(text, "\xe2\x80\xae") {
			t.Errorf("33: %q", text)
		}
	}
}

func TestBuildCodeSaysNoVerdict(t *testing.T) {
	t.Parallel()

	got := code(
		t,
		withDefs(
			needs+genX+loadM,
			"def m(name):\n    native.genrule()\n    getattr(native, \"x\")\n",
		),
	)
	all := strings.ToLower(
		strings.Join(slices.Concat(listed(got.Commands), listed(got.Unread)), " "),
	)

	for _, word := range []string{"safe", "clean", "secure", "trusted"} {
		if strings.Contains(all, word) {
			t.Errorf("36: %s in %s", word, all)
		}
	}
}

func generated(cmd string) map[string]string {
	return map[string]string{
		rootBuild: needs + "genrule(name = \"x\", srcs = [\"gen.sh\"], outs = [\"x.txt\"], cmd = \"" + cmd + "\")\n",
		"gen.sh":  "echo one\n",
	}
}

func with(all map[string]string, name, text string) map[string]string {
	all[name] = text

	return all
}

func TestBuildCodeNewIn(t *testing.T) {
	t.Parallel()

	old := generated("sh gen.sh")
	moved := with(generated("sh gen.sh"), rootBuild, "\n# note\n\n"+old[rootBuild])

	for name, row := range map[string]struct {
		old, fresh map[string]string
		// want counts what is added, changed, other code and unread.
		want [4]int
	}{
		"24 other command":  {old: old, fresh: generated("sh gen.sh x"), want: [4]int{0, 1, 0, 0}},
		"25 edited script":  {old: old, fresh: with(generated("sh gen.sh"), "gen.sh", "echo two\n"), want: [4]int{0, 1}},
		"26 README only":    {old: old, fresh: with(generated("sh gen.sh"), "README.md", "new"), want: [4]int{}},
		"27 moved down":     {old: old, fresh: moved, want: [4]int{}},
		"first command":     {old: map[string]string{}, fresh: old, want: [4]int{1}},
		"a command is gone": {old: old, fresh: map[string]string{}, want: [4]int{}},
		"29 unreadable now": {
			old: old, fresh: with(generated("sh gen.sh"), "gen/BUILD", "x = \"\n"), want: [4]int{0, 0, 0, 1},
		},
		"30 now needed":  {old: onlyBuild(libRule + genX), fresh: onlyBuild(needs + genX), want: [4]int{1}},
		"other code now": {old: map[string]string{}, fresh: map[string]string{cFile: ""}, want: [4]int{0, 0, 1}},
		"other code already": {
			old: map[string]string{cFile: ""}, fresh: map[string]string{"src/d.c": ""}, want: [4]int{},
		},
	} {
		older, newer := code(t, row.old), code(t, row.fresh)

		got, compared := claims.NewIn(&older, &newer)
		count := [4]int{len(got.Added), len(got.Changed), len(got.Foreign), len(got.Unread)}

		if !compared || count != row.want {
			t.Errorf("%s: %+v", name, got)
		}
	}

	older, newer := code(t, old), code(t, old)
	older.Rules--

	if _, ok := claims.NewIn(&older, &newer); ok {
		t.Error("31: other rules compared")
	}
}

func FuzzBuildCode(f *testing.F) {
	f.Add(needs+genX, "def m(name):\n    native.genrule(name = name)\n", externC)
	f.Add(
		"load(\":defs.bzl\", \"m\")\nm(name = \"x\", cc_deps = [\":y\"])",
		"x = \"",
		"include!(\"a.txt\");",
	)
	f.Add("a(b(c([{", ")))]}ctx.actions.run(", "#[cfg(test)] #[path = \"")

	f.Fuzz(func(t *testing.T, buildText, defs, source string) {
		buildText, defs = bounds.Grown(buildText, grownSource), bounds.Grown(defs, grownSource)
		source = bounds.Grown(source, grownSource)
		dir := writeTree(
			t,
			map[string]string{rootBuild: buildText, defsFile: defs, libFile: source},
		)

		var got claims.Code

		bounds.Check(
			t,
			len(buildText)+len(defs)+len(source),
			func() { got = claims.BuildCode(dir) },
		)

		bounds.RoundTrip(t, got)
	})
}
