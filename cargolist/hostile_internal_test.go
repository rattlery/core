package cargolist

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

const (
	hostileSize = 31 << 20
	mostMemory  = 200 << 20
	loadRules   = "load(\"@rattle//bazel:rules.bzl\", \"rattle_library\")\n"
	oneLibrary  = loadRules + "rattle_library(name = \"thing\")\n"
	version     = "1.0.0"
	licenceFile = "LICENSE"
)

type keeping map[string][]byte

func (k keeping) Read(_ context.Context, name string, _ int) ([]byte, error) {
	if data, there := k[name]; there {
		return data, nil
	}

	return nil, fs.ErrNotExist
}

func (k keeping) Write(_ context.Context, name string, data []byte) error {
	k[name] = append([]byte(nil), data...)

	return nil
}

func listOne(t *testing.T, full string, served keeping, data []byte) Outcome {
	t.Helper()

	sum := sumHex(data)
	lister := &Lister{
		Store:   served,
		Archive: func(context.Context, string) ([]byte, error) { return data, nil },
		Base:    "https://files.example/",
		First:   len(served) == 0,
	}

	out, err := lister.Run(t.Context(), []Package{{
		Name: full, Repository: "", Quarantined: false,
		Releases: []Release{
			{
				Version: version,
				SHA256:  sum,
				Reason:  "",
				Yanked:  false,
				Entry: []byte(
					`{"kind":"publish","name":"` + full + `","version":"` + version + `","sha256":"` + sum + `"}`,
				),
			},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}

	return out[0]
}

func filled(start, unit, end string) string {
	return start + strings.Repeat(unit, (hostileSize-len(start)-len(end))/len(unit)) + end
}

func manyBuildFiles(files, rules, size int) map[string]string {
	out := map[string]string{buildFile: oneLibrary, libRattle: ""}

	for file := range files {
		text := make([]string, rules)
		list := ",a=[" + strings.Repeat("1,", size/rules/len("1,")) + "])\n"

		for rule := range rules {
			text[rule] = "x(name=\"" + strconv.Itoa(rule) + "\"" + list
		}

		out["d"+strconv.Itoa(file)+"/BUILD"] = strings.Join(text, "")
	}

	return out
}

func manyFiles() map[string]string {
	out := map[string]string{buildFile: oneLibrary, libRattle: ""}
	for file := range 9000 {
		out["src/"+strconv.Itoa(file)+".rt"] = strings.Repeat(";", 3000)
	}

	return out
}

func hostile() map[string]map[string]string {
	semicolons := filled("", ";", "")
	atLimit := manyBuildFiles(8, 1000, 1<<10)
	atLimit["a/src/more.rt"] = semicolons[:hostileSize-1<<20]

	return map[string]map[string]string{
		"semicolons": {buildFile: oneLibrary, libRattle: semicolons},
		"semicolons, rule 1": {
			buildFile: oneLibrary[:len(oneLibrary)-2] + ", deps = [\"@rattle//library/std\"])\n",
			libRattle: semicolons,
		},
		"quotes": {buildFile: oneLibrary, libRattle: filled("", "'\\", "")},
		"Rattle.json": {
			rattleFile: filled(`{"crates":{"a":[`, "{},", "{}]}}"),
			libRattle:  "",
		},
		"many build files": manyBuildFiles(31, 1200, 1<<20-40<<10),
		"words, rule 1":    {buildFile: filled("", "a ", ""), libRattle: ""},
		"licence": {
			buildFile:   oneLibrary,
			libRattle:   "",
			licenceFile: filled("", "a ", ""),
		},
		"notice": {
			buildFile: oneLibrary,
			libRattle: "",
			"NOTICE":  filled("", "\n", ""),
		},
		"readme": {
			buildFile:   oneLibrary,
			libRattle:   "",
			"README.md": filled("", "#\n", ""),
		},
		"includes": {
			buildFile: oneLibrary,
			libRattle: filled("", "include!(\"lib.rt\");", ""),
		},
		"nested comments":          {buildFile: oneLibrary, libRattle: filled("", "/*", "")},
		"one text":                 {buildFile: oneLibrary, libRattle: filled("\"", "a", "\"")},
		"many files":               manyFiles(),
		"build files at the limit": atLimit,
		"JSON at the limit": {
			rattleFile: `{"crates":{"thing":{"path":".","unproved":[` + strings.Repeat(
				`"",`,
				80000,
			) + `""]}}}`,
			libRattle: "",
		},
	}
}

// The total that is allocated is never less than the peak, and it does not depend on when the collector runs.
func TestMemory(t *testing.T) { //nolint:paralleltest // another test would be counted too
	for name, files := range hostile() {
		data := SignedArchive(t, thing, version, "A sample.", nil, files)

		var before, after runtime.MemStats

		runtime.GC() //nolint:revive // what an earlier case left is collected before this one is counted
		runtime.ReadMemStats(&before)

		out := listOne(t, thing, keeping{}, data)

		runtime.ReadMemStats(&after)

		total := after.TotalAlloc - before.TotalAlloc + uint64(len(data))
		t.Logf("%s: %d MiB, added %q, %v", name, total>>20, out.Added, out.Hold)

		if (memoryBounded && total > mostMemory) || out.Err != nil {
			t.Errorf("%s: %d MiB, %v", name, total>>20, out.Err)
		}
	}
}

func TestOwnNames(t *testing.T) {
	t.Parallel()

	files := map[string]string{buildFile: oneLibrary, libRattle: ""}

	for full, short := range map[string]string{
		"gitlab.com/rattlery/newthing":  "",
		"gitlab.com/rattlery/x/hex2":    "",
		"gitlab.com/ratt1ery/hex":       "",
		"github.com/rattlery/newthing":  "rattlery__newthing",
		"github.com/rattlery/x/hex2":    "rattlery__hex2",
		"github.com/rattleryx/newthing": "rattleryx__newthing",
	} {
		got, err := ShortName(full)
		if got != short || (err == nil) != (short != "") {
			t.Errorf("%s: %q %v", full, got, err)
		}

		if short != "" {
			continue
		}

		data := SignedArchive(t, full, version, "A sample.", nil, files)
		if out := listOne(t, full, keeping{}, data); out.Hold == nil || out.Added != "" {
			t.Errorf("%s: %+v", full, out)
		}
	}
}

func TestFirstKeepsTheName(t *testing.T) {
	t.Parallel()

	served := keeping{}
	files := map[string]string{buildFile: oneLibrary, libRattle: ""}
	archiveOf := func(full string) []byte {
		return SignedArchive(t, full, version, "A sample.", nil, files)
	}

	const first, second = "github.com/someone/thing", "gitlab.com/someone/thing"

	if out := listOne(t, first, served, archiveOf(first)); out.Added == "" {
		t.Fatalf("%+v %v", out, out.Hold)
	}

	out := listOne(t, second, served, archiveOf(second))
	if out.Hold == nil || out.Hold.Rule.Row != RowTakenName || out.Added != "" {
		t.Fatalf("%+v %v", out, out.Hold)
	}
}

// What a builder with a fault would make of a package: the good one's Rattle.json over the bad one's files.
func faulty(t *testing.T, changes map[string]string) error {
	t.Helper()

	good := map[string]string{buildFile: oneLibrary, libRattle: "", "src/other.rt": ""}
	bad := map[string]string{buildFile: oneLibrary, libRattle: "", "src/other.rt": ""}

	maps.Copy(bad, changes)

	read := func(files map[string]string) *source {
		data := SignedArchive(t, thing, version, "A sample.", nil, files)

		src, err := readSource(data, thing, "someone__thing", &Release{
			Version: version, SHA256: sumHex(data), Reason: "", Entry: nil, Yanked: false,
		})
		if err != nil {
			t.Fatal(err)
		}

		return src
	}

	made, err := translate(read(good))
	if err != nil {
		t.Fatal(err)
	}

	other := SignedArchive(t, thing, version, "A sample.", nil, bad)
	src := read(bad)

	var left []string

	for name := range src.files {
		delete(made.files, name)

		if bazelFile(name) {
			left = append(left, name)
		} else {
			made.files[name] = src.files[name]
		}
	}

	made.files[addedNotice] = generalNotice(src, left)

	return check(proposalWith(t, other, src, made))
}

func TestCheckSeesFaults(t *testing.T) {
	t.Parallel()

	for name, changes := range map[string]map[string]string{
		"nothing": nil,
		"default sources said": {
			buildFile: loadRules + "rattle_library(name = \"thing\", root = \":src/lib.rt\", " +
				"srcs = [\"src/other.rt\", \"src/lib.rt\"], specs = [], proofs = [])\n",
		},
		"another module's override": {
			moduleFile: "bazel_dep(name = \"rattle\")\nlocal_path_override(module_name = \"x\", path = \"x\")\n",
		},
	} {
		err := faulty(t, changes)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	withArgument := func(argument string) map[string]string {
		return map[string]string{
			buildFile: loadRules + "rattle_library(name = \"thing\", " + argument + ")\n",
		}
	}
	withModule := func(text string) map[string]string {
		return map[string]string{moduleFile: "bazel_dep(name = \"rattle\")\n" + text + "\n"}
	}
	withLoad := func(load string) map[string]string {
		return map[string]string{buildFile: load + "\nrattle_library(name = \"thing\")\n"}
	}

	for name, changes := range map[string]map[string]string{
		"other srcs":          withArgument(`srcs = ["src/other.rt"]`),
		"other root":          withArgument(`root = "src/other.rt"`),
		"other specs":         withArgument(`specs = ["src/other.rt"]`),
		"other proofs":        withArgument(`proofs = ["src/other.rt"]`),
		"rule of another bzl": withLoad(`load("//x:rules.bzl", "rattle_library")`),
		"rule renamed":        withLoad(`load("//x:rules.bzl", rattle_library = "other")`),
		"rule not loaded":     withLoad(""),
		"override":            withModule(`local_path_override(module_name = "rattle", path = "x")`),
		"override, name last": withModule(`git_override(remote = "x", module_name = 'rattle')`),
		"override by a name":  withModule(`N = "rattle"\narchive_override(module_name = N)`),
		"override renamed":    withModule(`o = local_path_override\no(module_name = "rattle")`),
		"another rattle":      {moduleFile: `bazel_dep(name = "x", repo_name = "rattle")`},
		"no rattle":           {moduleFile: `module(name = "x")`},
		"include":             withModule(`include("//:x.MODULE.bazel")`),
		"splat":               withModule(`bazel_dep(**x)`),
	} {
		err := faulty(t, changes)
		if !errors.Is(err, errCheck) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestIgnoredFolder(t *testing.T) {
	t.Parallel()

	files := map[string]string{
		".bazelignore":     "# not built\nold/\n",
		"a/BUILD":          loadRules + "rattle_library(name = \"a\")\n",
		"a/src/lib.rt":     "",
		"old/b/BUILD":      loadRules + "rattle_library(name = \"b\")\n",
		"old/b/src/lib.rt": "",
		"older/BUILD":      loadRules + "rattle_library(name = \"older\")\n",
		"older/src/lib.rt": "",
	}
	served := keeping{}

	out := listOne(t, thing, served, SignedArchive(t, thing, version, "A sample.", nil, files))
	if out.Added == "" || out.Err != nil {
		t.Fatalf("%+v %v", out, out.Hold)
	}

	line := string(served[PackagePath("someone__thing")])
	if !strings.Contains(line, `"crates":["a","older"]`) {
		t.Error(line)
	}

	files["REPO.bazel"] = "ignore_directories([\"a\"])\n"

	out = listOne(t, thing, keeping{}, SignedArchive(t, thing, version, "A sample.", nil, files))
	if out.Hold == nil {
		t.Errorf("%+v", out)
	}
}

func TestSteadyReason(t *testing.T) {
	t.Parallel()

	data := SignedArchive(t, thing, version, "A sample.", nil, map[string]string{
		rattleFile: `{"zeta":1,"requires":1,"alpha":1,"beta":1,"packages":1}`,
		libRattle:  "",
	})

	want := listOne(t, thing, keeping{}, data).Hold

	for range 50 {
		got := listOne(t, thing, keeping{}, data).Hold
		if want == nil || got == nil || got.Detail != want.Detail || got.Rule.Row != want.Rule.Row {
			t.Fatalf("%v and %v", want, got)
		}
	}
}
