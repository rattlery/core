package claims

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rattlery/core/archive"
	"github.com/rattlery/core/manifest"
)

func TestForeignCodeIsReadInLinearTime(t *testing.T) { //nolint:paralleltest // it takes time
	// A quadratic reader needs hours for this, and a loaded machine some seconds.
	const size, most = 2 << 20, 20 * time.Second

	for name, part := range map[string]string{
		"escaped quotes": "x\\\" ", "comments": "/*", "attributes": "#[", "macros": "m!(", "raw": "r#",
		"paths": "#[path=\"a.rs\"]", "includes": "include!(", "externs": "extern{",
	} {
		for _, open := range []string{"", "\""} {
			file := filepath.Join(t.TempDir(), "lib.rt")

			err := os.WriteFile(file, []byte(open+strings.Repeat(part, size/len(part))), 0o600)
			if err != nil {
				t.Fatal(err)
			}

			cache := newForeignCache()
			start := time.Now()

			_, err = cache.readForeign(file)
			if spent := time.Since(start); err != nil || spent > most {
				t.Errorf("%s%s: %v, %v", open, name, spent, err)
			}
		}
	}
}

func TestForeignCodeWithABrokenPatternReadsEveryFile(t *testing.T) {
	t.Parallel()

	if !globs([]string{"\xff"}).MatchString("src/lib.rt") {
		t.Error("a file is left unread")
	}
}

func TestForeignCodeIsReadOnceThroughAliases(t *testing.T) {
	t.Parallel()

	const load = "load(\"@rattle//bazel:rules.bzl\", \"rattle_library\")\n"

	root, dep := t.TempDir(), t.TempDir()
	used := " = \"@rtly_bob_lib//:c\""

	tree(t, root, map[string]string{
		"BUILD.bazel":   load + "rattle_library(name = \"a\", deps = [\"//c:one\"])\n",
		"src/lib.rt":    "",
		"z/BUILD.bazel": load + "rattle_library(name = \"z\", deps = [\"//c:two\"])\n",
		"z/src/lib.rt":  "",
		"c/BUILD.bazel": load + "BOB" + used + "\nrattle_library(name = \"own\", deps = [BOB])\n" +
			"alias(name = \"one\", actual = \":own\")\nalias(name = \"two\", actual = \":one\")\n",
		"c/src/lib.rt":       "",
		archive.ManifestName: listing(t, "bob/lib"),
	})
	tree(t, dep, map[string]string{
		"BUILD.bazel":        load + "rattle_library(name = \"c\")\n",
		"src/lib.rt":         "",
		archive.ManifestName: listing(t),
	})

	first, second := label{pkg: "", name: "a"}, label{pkg: "z", name: "z"}
	walk := newClosure(root, map[label]bool{first: true, second: true})
	sources := map[string]string{"bob/lib": dep}

	for _, want := range []label{first, second} {
		_, err := walk.plan(want)
		if err != nil {
			t.Fatal(err)
		}
	}

	for _, want := range []label{first, second} {
		got, err := walk.foreign(want, sources)
		if err != nil || got.found || len(got.unchecked) > 0 || len(walk.restsOn(want)) != 1 {
			t.Errorf("%v: %+v, %v, rests %q", want, got, err, walk.restsOn(want))
		}

		// What was read once is not read again.
		for _, gone := range []string{dep, filepath.Join(root, "c", "src")} {
			err = os.RemoveAll(gone)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
}

func tree(t *testing.T, root string, all map[string]string) {
	t.Helper()

	for name, text := range all {
		file := filepath.Join(root, filepath.FromSlash(name))

		err := os.MkdirAll(filepath.Dir(file), 0o700)
		if err == nil {
			err = os.WriteFile(file, []byte(text), 0o600)
		}

		if err != nil {
			t.Fatal(err)
		}
	}
}

func listing(t *testing.T, deps ...string) string {
	t.Helper()

	hash := manifest.Hash([]byte("x"))

	man := manifest.Manifest{
		Name: "ann/app", Version: "0.1.0", Description: "App", License: "MIT",
		Toolchain: hash, Keywords: nil, Deps: []manifest.Dep{},
		Files:    []manifest.File{{Role: "source", Hash: hash, Size: 1}},
		CacheKey: "",
	}
	for _, name := range deps {
		man.Deps = append(man.Deps, manifest.Dep{Name: name, Version: "1.0.0", Manifest: hash})
	}

	key, code := manifest.CacheKey(man)
	if code != "" {
		t.Fatal(code)
	}

	man.CacheKey = key

	raw, err := manifest.Encode(man)
	if err != nil {
		t.Fatal(err)
	}

	return string(raw)
}
