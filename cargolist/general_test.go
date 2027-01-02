package cargolist_test

import (
	"archive/zip"
	"bytes"
	"io"
	"maps"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/cargolist"
)

const (
	rules   = "load(\"@rattle//bazel:rules.bzl\", \"rattle_library\", \"rattle_binary\")\n"
	library = rules + "rattle_library(name = \"a\")\n"
	module  = "module(name = \"x\")\nbazel_dep(name = \"rattle\", version = \"0.1.0\")\n"
	noText  = "pub fn f() {}\n"
	address = "github.com/someone/thing"

	rootBuild  = "BUILD.bazel"
	buildPath  = "a/BUILD.bazel"
	libPath    = "a/src/lib.rt"
	moduleName = "MODULE.bazel"
	ownFile    = "Rattle.json"
	plainBuild = "b/BUILD"
)

// A package of one library in the folder a, changed by the given files; an empty text removes a file.
func general(changes map[string]string) *vector {
	item := sample(address)
	item.Files = map[string]string{buildPath: library, libPath: noText}
	maps.Copy(item.Files, changes)
	maps.DeleteFunc(item.Files, func(_, text string) bool { return text == "-" })

	return &item
}

func outcome(t *testing.T, item *vector) (cargolist.Outcome, *store) {
	t.Helper()

	signed := archives{}
	release := signed.release(t, item)
	served := &store{files: map[string][]byte{}, fail: ""}

	return run(t, lister(served, signed), packageOf(item.Name, "", release))[0], served
}

func build(rule string) map[string]string {
	return map[string]string{buildPath: rules + rule}
}

func source(text string) map[string]string {
	return map[string]string{libPath: text, "a/src/more.rt": noText, "words.txt": "x"}
}

func unzipped(t *testing.T, served *store) map[string]string {
	t.Helper()

	data := served.files["archives/someone/someone__thing-1.0.0.zip"]

	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}

	files := map[string]string{}

	for _, member := range reader.File {
		file, err := member.Open()
		if err != nil {
			t.Fatal(err)
		}

		text, err := io.ReadAll(file)
		if err != nil {
			t.Fatal(err)
		}

		files[strings.TrimPrefix(member.Name, "someone__thing-1.0.0/")] = string(text)
	}

	return files
}

func TestTwoLibrariesAndProgram(t *testing.T) {
	t.Parallel()

	first := rules + "rattle_library(\n    name = \"a\",\n    deps = [\"//b:b\", \"@rattle//library/std\"],\n" +
		"    visibility = [\"//visibility:public\"],\n    tags = [\"x\"],\n    const_eval = True,\n" +
		"    threads = 4,\n    unproved = [\"m\"],\n    test_deps = [\"//b\"],\n)\n" +
		"rattle_binary(name = \"run\", deps = [\":a\"])\n"
	item := general(map[string]string{
		buildPath:         first,
		"a/src/main.rt":   noText,
		plainBuild:        rules + "rattle_library(name = \"b\", srcs = [\"src/lib.rs\"], root = \"src/lib.rs\")\n",
		"b/src/lib.rs":    noText,
		rootBuild:         "exports_files([\"LICENSE\"])\npackage(default_visibility = [\"//visibility:public\"])\n",
		moduleName:        module,
		"tools/gen.bzl":   "def f():\n    pass\n",
		"LICENSE":         "text\n",
		"NOTICE":          "the author's\n",
		"examples/x.rs":   "include_bytes!(\"flag.png\")\n",
		"c/d/BUILD.bazel": "",
	})

	out, served := outcome(t, item)
	if out.Added == "" || out.Hold != nil || out.Err != nil {
		t.Fatalf("%+v %v %v", out, out.Hold, out.Err)
	}

	files := unzipped(t, served)
	want := `{"crates":{"a":{"const_eval":true,"deps":["b","std"],"path":"a","test_deps":["b"],` +
		`"threads":4,"unproved":["m"]},` +
		`"b":{"deps":[],"path":"b"}},"name":"someone__thing","version":"1.0.0"}` + "\n"

	if files[ownFile] != want {
		t.Errorf("Rattle.json: %s", files[ownFile])
	}

	if files["NOTICE"] != "the author's\n" || files["a/src/main.rt"] != noText ||
		files["LICENSE"] != "text\n" {
		t.Errorf("files changed: %v", files)
	}

	wantLeftOut(t, files)

	line := string(served.files[cargolist.PackagePath("someone__thing")])
	if !strings.Contains(line, `"crates":["a","b"],"requires":{}`) {
		t.Errorf("line: %s", line)
	}
}

func wantLeftOut(t *testing.T, files map[string]string) {
	t.Helper()

	for _, left := range []string{rootBuild, buildPath, plainBuild, moduleName, "tools/gen.bzl"} {
		_, there := files[left]
		if there || !strings.Contains(files["RATTLERY-NOTICE"], "- "+left+" is left out.\n") {
			t.Errorf("%s: %s", left, files["RATTLERY-NOTICE"])
		}
	}
}

func TestOwnRattleJSON(t *testing.T) {
	t.Parallel()

	own := `{"name":"mine","version":"9","crates":{"z":{"path":"a","deps":["std"],"large":true},"w":{"path":"p"}}}`
	out, served := outcome(t, general(map[string]string{ownFile: own, "p/src/main.rt": noText}))

	if out.Added == "" || out.Hold != nil || out.Err != nil {
		t.Fatalf("%+v %v %v", out, out.Hold, out.Err)
	}

	want := `{"crates":{"w":{"path":"p"},"z":{"deps":["std"],"large":true,"path":"a"}},` +
		`"name":"someone__thing","version":"1.0.0"}` + "\n"
	if got := unzipped(t, served)[ownFile]; got != want {
		t.Errorf("Rattle.json: %s", got)
	}
}

func TestFits(t *testing.T) {
	t.Parallel()

	for name, changes := range map[string]map[string]string{
		"include in a comment": source("// include_str!(\"../../words.txt\")\n/* a /* b */ include_str!(\"x\") */\n"),
		"include in a text": source("const S: &str = \"include_str!(\\\"x\\\")\";\n" +
			"const R: &str = r#\"include!(\"y\")\"#;\n"),
		"include of a source": source("fn f<'a>(c: char) { let _ = '\"'; }\ninclude!(\"more.rt\");\n"),
		"path of a source":    source("#[path = \"more.rt\"]\nmod more;\n"),
		"no module file":      {moduleName: "-"},
		"build files of 256 KiB": build("rattle_library(name = \"a\")\n#" +
			strings.Repeat("x", 256<<10-1000)),
	} {
		out, _ := outcome(t, general(changes))
		if out.Added == "" || out.Hold != nil || out.Err != nil {
			t.Errorf("%s: %v %v", name, out.Hold, out.Err)
		}
	}
}

type heldCase struct {
	changes map[string]string
	row     cargolist.Row
}

func held(t *testing.T, cases map[string]heldCase) {
	t.Helper()

	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, served := outcome(t, general(test.changes))
			if out.Hold == nil || out.Hold.Rule.Row != test.row ||
				len(served.files["search.json"]) > len("[]\n") {
				t.Errorf("want %s, got %v %v", test.row, out.Hold, out.Err)
			}
		})
	}
}

func lib(attributes string) map[string]string {
	return build("rattle_library(name = \"a\", " + attributes + ")\n")
}

func TestHeldRows(t *testing.T) {
	t.Parallel()

	held(t, map[string]heldCase{
		"another package": {lib(`deps = ["@other//:x"]`), cargolist.RowNeedsPackage},
		"another library": {lib(`deps = ["@rattle//library/nope"]`), cargolist.RowNeedsPackage},
		"proved off":      {lib("proved = False"), cargolist.RowSetting},
		"fuel":            {lib("fuel = 3"), cargolist.RowSetting},
		"wrong type":      {lib(`threads = "4"`), cargolist.RowSetting},
		"own srcs":        {lib(`srcs = ["src/other.rt"]`), cargolist.RowSetting},
		"package setting": {
			build("package(features = [\"x\"])\nrattle_library(name = \"a\")\n"),
			cargolist.RowSetting,
		},
		"C code": {lib("cc_deps = []"), cargolist.RowForeignCode},
		"dep on a C rule": {
			build(
				"cc_library(name = \"c\")\nrattle_library(name = \"a\", deps = [\":c\"])\n",
			),
			cargolist.RowForeignCode,
		},
		"glob": {lib(`srcs = glob(["src/**"])`), cargolist.RowBuildFile},
		"variable": {
			build("D = []\nrattle_library(name = \"a\", deps = D)\n"),
			cargolist.RowBuildFile,
		},
		"select": {lib("deps = select({})"), cargolist.RowBuildFile},
		"loop": {
			build("[rattle_library(name = n) for n in [\"a\"]]\n"),
			cargolist.RowBuildFile,
		},
		"sum":             {lib("threads = 2 + 2"), cargolist.RowBuildFile},
		"two build files": {map[string]string{"a/BUILD": library}, cargolist.RowBuildFile},
		"label into a loop": {
			map[string]string{
				buildPath:  rules + "rattle_library(name = \"a\", deps = [\"//b:c\"])\n",
				plainBuild: "[cc_library(name = n) for n in [\"c\"]]\n",
			},
			cargolist.RowBuildFile,
		},
		"no such label": {lib(`deps = [":gone"]`), cargolist.RowBuildFile},
	})
}

func TestHeldLayoutAndNames(t *testing.T) {
	t.Parallel()

	held(t, map[string]heldCase{
		"two in one folder": {
			build("rattle_library(name = \"a\")\nrattle_library(name = \"b\")\n"),
			cargolist.RowLayout,
		},
		"no src/lib": {
			map[string]string{libPath: "-", "a/x.rt": noText},
			cargolist.RowLayout,
		},
		"both roots":         {map[string]string{"a/src/lib.rs": noText}, cargolist.RowLayout},
		"own root":           {lib(`root = "src/a.rt"`), cargolist.RowLayout},
		"package in sources": {map[string]string{"a/src/sub/BUILD": ""}, cargolist.RowLayout},
		"code in proofs":     {map[string]string{"a/proofs/p.rt": noText}, cargolist.RowLayout},
		"data file": {
			source("include_str!(\"../../words.txt\");\n"),
			cargolist.RowDataFile,
		},
		"data file by a name": {
			source("include!(concat!(env!(\"X\"), \"/a.rs\"));\n"),
			cargolist.RowDataFile,
		},
		"missing source": {source("include!(\"gone.rt\");\n"), cargolist.RowDataFile},
		"path out": {
			source("#[path = \"../../words.txt\"]\nmod m;\n"),
			cargolist.RowDataFile,
		},
		"crate name":       {build("rattle_library(name = \"A-b\")\n"), cargolist.RowName},
		"name of std":      {build("rattle_library(name = \"std\")\n"), cargolist.RowName},
		"name of a device": {build("rattle_library(name = \"nul\")\n"), cargolist.RowName},
		"program's name": {map[string]string{
			"a/src/main.rt":     noText,
			"a_main/BUILD":      rules + "rattle_library(name = \"a_main\")\n",
			"a_main/src/lib.rt": noText,
		}, cargolist.RowName},
		"flag of a proof": {map[string]string{"a/proofs/-x.antt": ""}, cargolist.RowFileName},
		"too long for a zip": {
			map[string]string{
				"d/d/" + strings.Repeat("a", 60) + "/" + strings.Repeat("b", 60) + "/" + strings.Repeat("c", 60): "",
			},
			cargolist.RowFileName,
		},
		"own notice file": {map[string]string{"rattlery-notice": "x"}, cargolist.RowFileName},
		"no library":      {build("rattle_binary(name = \"a\")\n"), cargolist.RowLibrary},
		"no build file":   {map[string]string{buildPath: "-"}, cargolist.RowLibrary},
	})
}

func TestHeldHostile(t *testing.T) {
	t.Parallel()

	other := "load(\"//x:rules.bzl\", \"rattle_library\")\nrattle_library(name = \"a\")\n"
	folders := map[string]string{}

	for i := range 1100 {
		folder := "f" + strconv.Itoa(i)
		folders[folder+"/BUILD"] = rules + "rattle_library(name = \"" + folder + "\")\n"
		folders[folder+"/src/lib.rt"] = noText
	}

	held(t, map[string]heldCase{
		"rule of the same name": {map[string]string{buildPath: other}, cargolist.RowForeignCode},
		"renamed rule": {
			map[string]string{
				buildPath: "load(\"@rattle//bazel:rules.bzl\", l = \"rattle_library\")\n" +
					"l(name = \"a\")\n",
			},
			cargolist.RowBuildFile,
		},
		"redefined rule": {
			build(
				"def rattle_library(**kwargs):\n    pass\nrattle_library(name = \"a\")\n",
			),
			cargolist.RowBuildFile,
		},
		"rule not loaded": {
			map[string]string{buildPath: "rattle_library(name = \"a\")\n"},
			cargolist.RowBuildFile,
		},
		"dict splat":    {lib(`**{"proved": False}`), cargolist.RowBuildFile},
		"label upwards": {lib(`deps = ["//../x:x"]`), cargolist.RowBuildFile},
		"deep nesting": {
			lib("tags = " + strings.Repeat("[", 100) + strings.Repeat("]", 100)),
			cargolist.RowBuildFile,
		},
		"over 256 KiB": {build("#" + strings.Repeat("x", 256<<10)), cargolist.RowSize},
		"many folders": {folders, cargolist.RowSize},
	})
}

func TestHeldModuleAndRattleJSON(t *testing.T) {
	t.Parallel()

	own := func(crates string) map[string]string {
		return map[string]string{ownFile: `{"name":"n","version":"1","crates":` + crates + "}"}
	}
	modules := func(line string) map[string]string {
		return map[string]string{moduleName: module + line + "\n"}
	}

	held(t, map[string]heldCase{
		"override": {
			modules(`local_path_override(module_name = "rattle", path = "x")`),
			cargolist.RowForeignCode,
		},
		"override by a name": {
			modules(`git_override(module_name = N, remote = "x")`),
			cargolist.RowForeignCode,
		},
		"aliased override": {modules("o = local_path_override"), cargolist.RowForeignCode},
		"another rattle": {
			modules(`bazel_dep(name = "fake", repo_name = "rattle")`),
			cargolist.RowForeignCode,
		},
		"repository rattle": {
			modules(`http_archive(name = "rattle", urls = [])`),
			cargolist.RowForeignCode,
		},
		"module is rattle": {modules(`module(name = "rattle")`), cargolist.RowForeignCode},
		"included module":  {modules(`include("//:x.MODULE.bazel")`), cargolist.RowForeignCode},
		"cut module":       {modules(`bazel_dep(name =`), cargolist.RowForeignCode},
		"no rattle": {
			map[string]string{moduleName: "module(name = \"x\")\n"},
			cargolist.RowForeignCode,
		},
		"Rattle.json key": {
			map[string]string{ownFile: `{"crates":{},"x":1}`},
			cargolist.RowSetting,
		},
		"Rattle.json needs": {
			map[string]string{ownFile: `{"requires":{}}`},
			cargolist.RowNeedsPackage,
		},
		"Rattle.json dep":    {own(`{"a":{"path":"a","deps":["q"]}}`), cargolist.RowNeedsPackage},
		"Rattle.json out":    {own(`{"a":{"path":"../a"}}`), cargolist.RowLayout},
		"Rattle.json twice":  {own(`{"a":{"path":"a"},"b":{"path":"a"}}`), cargolist.RowLayout},
		"Rattle.json broken": {map[string]string{ownFile: `{}{}`}, cargolist.RowBuildFile},
		"Rattle.json empty":  {own(`{}`), cargolist.RowLibrary},
	})
}
