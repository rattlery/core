package claims_test

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
)

const (
	rootMatcher = `config_setting(
    name = "avx512",
    define_values = {"vcdiff": "avx512"},
    visibility = ["//visibility:public"],
)
`
	wide          = "x86-64-v4+vbmi2+vnni+vpopcntdq"
	chosen        = `select({"//:avx512": "` + wide + `", "//conditions:default": ""})`
	assigned      = "PROCESSOR = " + chosen + "\n"
	docstring     = `"""Only the AVX-512 build may call the AVX-512 machine code."""` + "\n\n"
	loadedName    = `load("//:processor.bzl", "PROCESSOR")` + "\n"
	byName        = "processor = PROCESSOR"
	moduleBazel   = `module(name = "a")` + "\n"
	workspaceFile = "MODULE.bazel"
	processorFile = "processor.bzl"
	bulkBuild     = "bulk/BUILD.bazel"
)

// fast is a workspace of one library that loads its processor as rattle-vc-diff does.
func fast(changes map[string]string) map[string]string {
	out := map[string]string{
		workspaceFile: moduleBazel,
		rootBuild:     rootMatcher,
		processorFile: docstring + assigned,
		bulkBuild: rulesLoad + loadedName +
			"rattle_library(name = \"bulk\", " + byName + ")\n" +
			"rattle_test(name = \"bulk_test\", crate = \":bulk\", " + byName + ")\n",
		"bulk/src/lib.rt": source,
	}
	maps.Copy(out, changes)

	return out
}

func written(processor string) map[string]string {
	return map[string]string{bulkBuild: rulesLoad +
		"rattle_library(name = \"bulk\", processor = " + processor + ")\n"}
}

func loading(load, args string) map[string]string {
	return map[string]string{bulkBuild: rulesLoad + load +
		"rattle_library(name = \"bulk\", " + args + ")\n"}
}

func refused(t *testing.T, cases map[string]map[string]string) {
	t.Helper()

	for what, changes := range cases {
		bundle, err := claims.Package(files(t, fast(changes)))
		if !errors.Is(err, claims.ErrRefused) {
			t.Errorf("%s: %v %+v", what, err, bundle.Properties)
		}
	}
}

func TestPackageTakesAProcessorThatIsPlainByDefault(t *testing.T) {
	t.Parallel()

	quotedV3 := `"x86-64-v3"`

	for what, changes := range map[string]map[string]string{
		"loaded":          nil,
		"no docstring":    {processorFile: "# note\n" + assigned},
		"empty":           written(`""`),
		"v3":              written(quotedV3),
		"a select":        written(chosen),
		"loaded v3":       {processorFile: "PROCESSOR = " + quotedV3 + "\n"},
		"other branch v3": written(`select({"//:avx512": "x86-64-v3", "//conditions:default": "",},)`),
		"a folder": {
			bulkBuild: rulesLoad + `load("//cfg/x:p.bzl", "PROCESSOR")` + "\n" +
				"rattle_library(name = \"bulk\", " + byName + ")\n",
			"cfg/x/BUILD": "",
			"cfg/x/p.bzl": assigned,
		},
	} {
		tree := fast(changes)

		bundle, err := claims.Package(files(t, tree))
		if err != nil || len(bundle.Libraries) != 1 || len(bundle.Warnings) != 0 {
			t.Errorf("%s: %v %q", what, err, bundle.Warnings)

			continue
		}

		_, err = claims.Locate(files(t, tree), "bulk")
		if err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestPackageRefusesAKeyThatABuildWithoutFlagsMayMeet(t *testing.T) {
	t.Parallel()

	setting := func(args string) map[string]string {
		return map[string]string{rootBuild: `config_setting(name = "avx512", ` + args + ")\n"}
	}
	key := func(label string) map[string]string {
		return written(`select({"` + label + `": "` + wide + `", "//conditions:default": ""})`)
	}
	below := key("//sub:avx512")
	below["sub/BUILD.bazel"] = rootMatcher

	const defines = `define_values = {"a": "b"}`

	refused(t, map[string]map[string]string{
		"a platform":     key("@platforms//cpu:x86_64"),
		"below the root": below,
		"not declared":   key("//:other"),
		"constraints":    setting(`constraint_values = ["@platforms//cpu:x86_64"]`),
		"values":         setting(`values = {"compilation_mode": "fastbuild"}`),
		"flag values":    setting(`flag_values = {":f": "1"}`),
		"both":           setting(defines + `, constraint_values = ["@platforms//os:linux"]`),
		"no define":      setting(`visibility = ["//visibility:public"]`),
		"no default":     written(`select({"//:avx512": ""})`),
		"two arguments":  written(`select({"//conditions:default": ""}, no_match_error = "x")`),
		"joined":         written(chosen + ` + ""`),
	})

	tree := fast(nil)
	delete(tree, workspaceFile)

	_, err := claims.Package(files(t, tree))
	if !errors.Is(err, claims.ErrRefused) {
		t.Error("no module file", err)
	}

	tree[claims.AuthorFile] = moduleBazel

	_, err = claims.Package(files(t, tree))
	if err != nil {
		t.Error("the unpacked author's file", err)
	}
}

func TestPackageRefusesAProcessorThatIsNotPlainByDefault(t *testing.T) {
	t.Parallel()

	preferred := `select({"@platforms//cpu:x86_64": "` + wide + `", "//conditions:default": ""})`

	refused(t, map[string]map[string]string{
		"literal":         written(`"` + wide + `"`),
		"a wide default":  written(`select({"//conditions:default": "` + wide + `"})`),
		"loaded literal":  {processorFile: `PROCESSOR = "` + wide + `"` + "\n"},
		"always met":      {processorFile: "PROCESSOR = " + preferred + "\n"},
		"a fourth value":  written(`"x86-64-v5"`),
		"a fourth branch": written(`select({"//:avx512": "v5", "//conditions:default": ""})`),
		"a space":         written(`"x86-64-v3 "`),
		"a capital":       written(`"X86-64-V3"`),
		"an escape":       written(`"x86-64-v\x33"`),
		"a default twice": written(
			`select({"//conditions:default": "", "//conditions:default": ""})`,
		),
		"not a string":    written("True"),
		"an unbound name": written("PROCESSOR"),
	})
}

func TestPackageRefusesAMatcherThatIsNotTheNativeRule(t *testing.T) {
	t.Parallel()

	const fake = `load("//:fake.bzl", "config_setting")` + "\n"

	refused(t, map[string]map[string]string{
		"a macro": {
			rootBuild: `load("//:fake.bzl", "avx")` + "\n" + `avx(name = "avx512")` + "\n",
		},
		"a loaded look-alike": {rootBuild: fake + rootMatcher},
		"loaded after":        {rootBuild: rootMatcher + fake},
		"an alias":            {rootBuild: `alias(name = "avx512", actual = "//x:y")` + "\n"},
		"assigned over":       {rootBuild: "config_setting = 1\n" + rootMatcher},
		"a file not read":     {rootBuild: rootMatcher + "if True:\n    pass\n"},
	})
}

func TestPackageRefusesAModuleFileThatDoesMoreThanAssign(t *testing.T) {
	t.Parallel()

	cases := map[string]map[string]string{}

	for what, text := range map[string]string{
		"select redefined":   "def select(x):\n    return \"\"\n" + assigned,
		"select assigned":    "select = len\n" + assigned,
		"the rule redefined": assigned + "def rattle_library(**kwargs):\n    pass\n",
		"a function":         "PROCESSOR = pick()\n",
		"a load":             `load("//:o.bzl", "select")` + "\n" + assigned,
		"a condition":        assigned + "if True:\n    pass\n",
		"joined":             "PROCESSOR = " + chosen + ` + "x"` + "\n",
		"joined strings":     `PROCESSOR = "x86-64-" + "v3"` + "\n",
		"assigned twice":     assigned + assigned,
		"two statements":     `PROCESSOR = ""; PROCESSOR = "` + wide + `"` + "\n",
		"another name":       "OTHER = \"\"\n",
		"indented":           "  " + assigned,
		"a lone return":      "# x\rPROCESSOR = \"" + wide + "\"\n" + assigned,
		"an escape":          `PROCESSOR = "\x78"` + "\n",
		"a second string":    docstring + docstring + assigned,
	} {
		cases[what] = map[string]string{processorFile: text}
	}

	refused(t, cases)
}

func TestPackageRefusesANameThatMayStandForAnotherValue(t *testing.T) {
	t.Parallel()

	with := func(load, after string) map[string]string {
		return map[string]string{bulkBuild: rulesLoad + load +
			"rattle_library(name = \"bulk\", " + byName + ")\n" + after}
	}
	other := `load("//:o.bzl", "PROCESSOR")` + "\n"

	refused(t, map[string]map[string]string{
		"assigned before": with(loadedName+"PROCESSOR = \"\"\n", ""),
		"assigned after":  with(loadedName, "PROCESSOR = \"\"\n"),
		"loaded twice":    with(loadedName+other, ""),
		"loaded again":    with(loadedName, other),
		"used elsewhere":  with(loadedName, "exports_files(PROCESSOR)\n"),
		"in another rule": with(loadedName, "genrule(name = \"g\", processor = PROCESSOR)\n"),
		"an aliased load": loading(`load("//:processor.bzl", PROCESSOR = "OTHER")`+"\n", byName),
		"another alias": loading(
			`load("//:processor.bzl", P = "PROCESSOR")`+"\n",
			"processor = P",
		),
		"an escaped module": loading(`load("//:processor\x2ebzl", "PROCESSOR")`+"\n", byName),
		"a lone return":     with(loadedName+"# x\rPROCESSOR = 1\n", ""),
	})
}

func TestPackageRefusesAModuleFileOutsideTheModule(t *testing.T) {
	t.Parallel()

	from := func(module string, extra map[string]string) map[string]string {
		out := loading(`load("`+module+`", "PROCESSOR")`+"\n", byName)
		maps.Copy(out, extra)

		return out
	}
	sub := map[string]string{"sub/BUILD": "", "sub/p.bzl": assigned}
	nested := maps.Clone(sub)
	nested["sub/MODULE.bazel"] = moduleBazel
	repo := maps.Clone(sub)
	repo["sub/REPO.bazel"] = ""

	refused(t, map[string]map[string]string{
		"another repository": from("@other//:processor.bzl", nil),
		"this repository":    from("@//:processor.bzl", nil),
		"no package path":    from(":processor.bzl", nil),
		"up":                 from("//sub/..:processor.bzl", sub),
		"a path as a name":   from("//:sub/p.bzl", sub),
		"a nested module":    from("//sub:p.bzl", nested),
		"a nested repo":      from("//sub:p.bzl", repo),
		"no package":         from("//other:p.bzl", map[string]string{"other/p.bzl": assigned}),
		"no file":            from("//:none.bzl", nil),
	})
}

func TestPackageRefusesAModuleFileThatIsALink(t *testing.T) {
	t.Parallel()

	dir := files(t, fast(map[string]string{"real.txt": assigned}))
	link := filepath.Join(dir, processorFile)

	err := os.Remove(link)
	if err != nil {
		t.Fatal(err)
	}

	err = os.Symlink("real.txt", link)
	if err != nil {
		t.Skip("no symlinks here:", err)
	}

	_, err = claims.Package(dir)
	if !errors.Is(err, claims.ErrRefused) {
		t.Error(err)
	}
}

func TestPackageRefusesADependencyBuiltForAWideProcessor(t *testing.T) {
	t.Parallel()

	refused(t, map[string]map[string]string{"wide below": {
		bulkBuild: rulesLoad +
			`rattle_library(name = "bulk", deps = ["//examples/wide"])` + "\n",
		"examples/wide/BUILD.bazel": rulesLoad +
			`rattle_library(name = "wide", processor = "` + wide + `")` + "\n",
		"examples/wide/src/lib.rt": source,
	}})
}

// loadedTargets is a library and n targets of a comprehension, all built for a loaded name.
func loadedTargets(rule, before, after string, n int) string {
	names := make([]string, n)
	for i := range names {
		names[i] = strconv.Quote("bin" + strconv.Itoa(i))
	}

	return rulesLoad + `load("//:p.bzl", "P")` + "\n" + before +
		`rattle_library(name = "csv", processor = P)` + "\n" + after +
		"[" + rule + `(name = n, crate = ":csv", processor = P) for n in [` +
		strings.Join(names, ", ") + "]]\n"
}

func processorTree(build string) map[string]string {
	return map[string]string{
		workspaceFile: moduleBazel,
		rootBuild:     build,
		libFile:       source,
		"p.bzl":       `P = "x86-64-v3"` + "\n",
		"BUILD":       "",
	}
}

func TestPackageRefusesAReboundNameBesideAComprehension(t *testing.T) {
	t.Parallel()

	const (
		wider = `P = "x86-64-v4"` + "\n"
		loop  = `[rattle_binary(name = P) for P in ["c"]]` + "\n"
	)

	for what, around := range map[string][2]string{
		"assigned before the library": {wider, ""},
		"assigned after the library":  {"", wider},
		"added to":                    {`P += "-x"` + "\n", ""},
		"set with another":            {`P, Q = "x86-64-v4", ""` + "\n", ""},
		"a loop variable":             {"", loop},
		"in a nested list":            {"", "x = [[P]]\n"},
		"rebound by a nested list":    {"P = [[P]]\n", ""},
	} {
		for _, rule := range []string{"rattle_binary", "rattle_test"} {
			for n := 1; n <= 4; n++ {
				out := claimed(t, processorTree(loadedTargets(rule, around[0], around[1], n)))
				if len(out.got) != 0 {
					t.Errorf("%s, %d of %s: %v %s", what, n, rule, out.got, out.warnings)
				}
			}
		}
	}
}

func TestPackageReadsALoadedProcessorOfAComprehensionAsWrittenOut(t *testing.T) {
	t.Parallel()

	for _, rule := range []string{"rattle_binary", "rattle_test"} {
		for count := 1; count <= 3; count++ {
			written := append(make([]string, 0, count+2),
				rulesLoad+`load("//:p.bzl", "P")`,
				`rattle_library(name = "csv", processor = P)`,
			)
			for i := range count {
				written = append(written, rule+`(name = "bin`+strconv.Itoa(i)+
					`", crate = ":csv", processor = P)`)
			}

			want := claimed(t, processorTree(strings.Join(written, "\n")+"\n"))
			got := claimed(t, processorTree(loadedTargets(rule, "", "", count)))

			if len(want.got) != 1 || !slices.Equal(got.got, want.got) ||
				got.warnings != want.warnings {
				t.Errorf("%d of %s: %v %s, written out %v %s",
					count, rule, got.got, got.warnings, want.got, want.warnings)
			}
		}
	}
}
