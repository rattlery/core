package cargolist

import (
	"errors"
	"maps"
	"testing"
)

func generalProposal(t *testing.T, build, code string, extra map[string]string) (*proposal, error) {
	t.Helper()

	files := map[string]string{buildFile: build, libRattle: code, licenceFile: "text\n"}
	maps.Copy(files, extra)

	return proposalOf(t, SignedArchive(t, thing, "1.0.0", "A sample.", nil, files))
}

const twoSettings = "load(\"@rattle//bazel:rules.bzl\", \"rattle_library\")\n" +
	"rattle_library(\n    name = \"thing\",  # its name\n    deps = [\"@rattle//library/std\",],\n" +
	"    threads = 4,\n    unproved = ['a(b'],\n    sliced = False,\n)\n"

func TestCheckGeneral(t *testing.T) {
	t.Parallel()

	own := map[string]string{"Rattle.json": `{"crates":{"thing":{"path":".","deps":["std"]}}}`}

	for _, extra := range []map[string]string{nil, own} {
		good, err := generalProposal(t, twoSettings, "pub fn f() {}\n", extra)
		if err != nil {
			t.Fatal(err)
		}

		err = check(good)
		if err != nil {
			t.Fatal(err)
		}
	}

	for name, change := range map[string]func(*proposal){
		"a changed setting": func(bad *proposal) { bad.zip = replaced(bad.zip, `"threads":4`, `"threads":5`) },
		"a changed source":  func(bad *proposal) { bad.zip = replaced(bad.zip, "pub fn", "pub Fn") },
		"a changed notice":  func(bad *proposal) { bad.zip = replaced(bad.zip, "is left out", "is kept out") },
		"another crate name": func(bad *proposal) {
			bad.updated = replaced(bad.updated, `"crates":["thing"]`, `"crates":["thin"]`)
		},
		"another archive": func(bad *proposal) { bad.archive = replaced(bad.archive, "text", "next") },
	} {
		broken, err := generalProposal(t, twoSettings, "pub fn f() {}\n", nil)
		if err != nil {
			t.Fatal(err)
		}

		change(broken)

		err = check(broken)
		if !errors.Is(err, errCheck) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A builder whose reader is wrong is stopped by the check.
func TestCheckSeesDroppedSetting(t *testing.T) {
	t.Parallel()

	prop, err := generalProposal(t, twoSettings, "pub fn f() {}\n", nil)
	if err != nil {
		t.Fatal(err)
	}

	more := SignedArchive(t, thing, "1.0.0", "A sample.", nil, map[string]string{
		buildFile:   twoSettings + "rattle_library(name = \"other\")\n",
		libRattle:   "pub fn f() {}\n",
		licenceFile: "text\n",
	})

	signed, err := signedFiles(more)
	if err != nil {
		t.Fatal(err)
	}

	zipped, err := zipMembers(prop.zip, "someone__thing-1.0.0")
	if err != nil {
		t.Fatal(err)
	}

	written, err := cratesOf(zipped[checkRattle])
	if err != nil {
		t.Fatal(err)
	}

	err = checkLibraries(signed, written.crates)
	if !errors.Is(err, errCheck) {
		t.Error(err)
	}
}

// Whatever the builder's reader takes, the check has to take too, and nothing may panic.
func FuzzBuildFile(f *testing.F) {
	f.Add(twoSettings, "pub fn f() {}\n", "module(name = \"x\")\nbazel_dep(name = \"rattle\")\n")
	f.Add(
		"rattle_library(name = \"thing\", deps = [\":thing\"])",
		"include!(r#\"x\"#); /* /* */",
		"a(b=",
	)
	f.Add(
		"load(\"@rattle//bazel:rules.bzl\", \"rattle_library\")\nrattle_library(name=\"thing\")\n",
		"'\\",
		"x(name=",
	)

	f.Fuzz(func(t *testing.T, build, code, module string) {
		prop, err := generalProposal(t, build, code, map[string]string{moduleFile: module})
		if err != nil {
			if _, held := errors.AsType[*HoldError](err); !held {
				t.Fatal(err)
			}

			return
		}

		err = check(prop)
		if err != nil {
			t.Fatalf("%q: %v", build, err)
		}
	})
}
