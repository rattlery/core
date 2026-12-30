package claims_test

import (
	"fmt"
	"io/fs"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/rattlery/core/claims"
)

func unsaved(t *testing.T, disk fs.FS) fstest.MapFS {
	t.Helper()

	held := fstest.MapFS{}

	err := fs.WalkDir(disk, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}

		raw, err := fs.ReadFile(disk, name)
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}

		held["edited/"+name] = &fstest.MapFile{Data: raw, Mode: 0, ModTime: time.Time{}, Sys: nil}

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	return held
}

func raced() bool {
	info, _ := debug.ReadBuildInfo()

	return info != nil && slices.ContainsFunc(info.Settings, func(one debug.BuildSetting) bool {
		return one.Key == "-race" && one.Value == "true"
	})
}

func TestOverlayGivesWhatTheDiskGives(t *testing.T) {
	t.Parallel()

	sample := writeTree(t, map[string]string{
		libFile:                "mod text;\nmod io;\n" + contractSample,
		"src/text/mod.rt":      "pub fn g() -> u8 ensures { result ≡ 3 } { 3 }",
		ioFile:                 "pub fn h() -> u8 ensures { result ≡ 2 } { 2 }",
		"lemmas/Square.antt":   "pub square : ⊤\n",
		"lemmas/ForTests.antt": "pub only-tests : ⊤\n",
	})

	for _, dir := range []string{"../twin", "testdata", sample} {
		want := claims.SourceProperties(dir, "demo", []string{"A.b"}, []string{"io"})
		got := claims.SourcePropertiesFS(
			unsaved(t, os.DirFS(dir)), "edited", "demo", []string{"A.b"}, []string{"io"},
		)

		if !slices.Equal(got, want) {
			t.Errorf("%s: got %+v, want %+v", dir, got, want)
		}
	}
}

func TestOverlayDropsARemovedEnsures(t *testing.T) {
	t.Parallel()

	const removed = "    ensures { result ≡ specs.lower b }\n"

	text := unsaved(t, os.DirFS("../twin"))
	before := claims.SourcePropertiesFS(text, "edited", "twin", nil, nil)
	lib := text["edited/src/lib.rt"]

	if !strings.Contains(string(lib.Data), removed) {
		t.Fatal("twin no longer has the ensures to remove")
	}

	lib.Data = []byte(strings.Replace(string(lib.Data), removed, "", 1))

	var after []claims.Property

	fastest := time.Hour

	for range 20 {
		start := time.Now()
		after = claims.SourcePropertiesFS(text, "edited", "twin", nil, nil)
		fastest = min(fastest, time.Since(start))
	}

	if len(after) != len(before)-1 {
		t.Errorf("got %d properties, had %d", len(after), len(before))
	}

	// The race detector slows the read many times over.
	if !raced() && fastest > 5*time.Millisecond {
		t.Errorf("reading twin took %s", fastest)
	}
}
