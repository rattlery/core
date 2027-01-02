package cargolist_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/rattlery/core/cargolist"
	"github.com/rattlery/core/manifest"
)

const base = "https://files.rattlery.com/rattle-index/"

var errBroken = errors.New("broken")

type vector struct {
	Files       map[string]string `json:"files"`
	Name        string            `json:"name"`
	Version     string            `json:"version"`
	Sha256      string            `json:"sha256"`
	Archive     string            `json:"archive"`
	Repository  string            `json:"repository"`
	Description string            `json:"description"`
	Line        string            `json:"line"`
	LineSha256  string            `json:"lineSha256"`
}

type vectorFile struct {
	Live []vector `json:"live"`
	Made []vector `json:"made"`
}

func vectors(t *testing.T) vectorFile {
	t.Helper()

	data, err := os.ReadFile("../testdata/cargolist/vectors.json")
	if err != nil {
		t.Fatal(err)
	}

	var all vectorFile

	err = json.Unmarshal(data, &all)
	if err != nil {
		t.Fatal(err)
	}

	return all
}

type store struct {
	files map[string][]byte
	fail  string
}

func (s *store) Read(_ context.Context, name string, _ int) ([]byte, error) {
	if name == s.fail {
		return nil, errBroken
	}

	data, ok := s.files[name]
	if !ok {
		return nil, fs.ErrNotExist
	}

	return data, nil
}

func (s *store) Write(_ context.Context, name string, data []byte) error {
	s.files[name] = bytes.Clone(data)

	return nil
}

type archives map[string][]byte

func (a archives) get(_ context.Context, sum string) ([]byte, error) {
	data, ok := a[sum]
	if !ok {
		return nil, errBroken
	}

	return data, nil
}

func sumOf(data []byte) string {
	sum := sha256.Sum256(data)

	return hex.EncodeToString(sum[:])
}

func entryOf(name, version, sum string) []byte {
	return []byte(
		`{"kind":"publish","name":"` + name + `","version":"` + version + `","sha256":"` + sum + `"}`,
	)
}

func (a archives) release(t *testing.T, item *vector, deps ...manifest.Dep) cargolist.Release {
	t.Helper()

	data := cargolist.SignedArchive(t, item.Name, item.Version, item.Description, deps, item.Files)
	sum := sumOf(data)
	a[sum] = data

	return cargolist.Release{
		Version: item.Version,
		SHA256:  sum,
		Reason:  "",
		Entry:   entryOf(item.Name, item.Version, sum),
		Yanked:  false,
	}
}

func packageOf(name, repository string, releases ...cargolist.Release) cargolist.Package {
	return cargolist.Package{
		Name:        name,
		Repository:  repository,
		Releases:    releases,
		Quarantined: false,
	}
}

func lister(served *store, signed archives) *cargolist.Lister {
	return &cargolist.Lister{Store: served, Archive: signed.get, Base: base, First: true}
}

func run(t *testing.T, list *cargolist.Lister, packages ...cargolist.Package) []cargolist.Outcome {
	t.Helper()

	outcomes, err := list.Run(t.Context(), packages)
	if err != nil {
		t.Fatal(err)
	}

	return outcomes
}

func servedPackages(t *testing.T, live []vector, signed archives) []cargolist.Package {
	t.Helper()

	packages := make([]cargolist.Package, 0, len(live))

	for _, item := range live { //nolint:gocritic // a handful of vectors
		data, err := os.ReadFile("../testdata/cargolist/" + item.Archive)
		if err != nil {
			t.Fatal(err)
		}

		signed[item.Sha256] = data
		packages = append(packages, packageOf(item.Name, item.Repository, cargolist.Release{
			Version: item.Version, SHA256: item.Sha256, Reason: "",
			Entry: entryOf(item.Name, item.Version, item.Sha256), Yanked: false,
		}))
	}

	return packages
}

func TestServedBytes(t *testing.T) {
	t.Parallel()

	live := vectors(t).Live
	signed := archives{}

	packages := servedPackages(t, live, signed)

	list := lister(&store{files: map[string][]byte{}, fail: ""}, signed)

	for i, item := range live {
		built, err := list.Build(t.Context(), &packages[i], &packages[i].Releases[0])
		if err != nil {
			t.Fatal(err)
		}

		if sumOf(built.Line) != item.LineSha256 ||
			!strings.Contains(string(built.Line), sumOf(built.Zip)) {
			t.Errorf("%s: got %s", item.Name, built.Line)
		}
	}

	for _, out := range run(t, list, packages...) {
		if out.Added == "" || out.Err != nil || out.Hold != nil {
			t.Errorf("%s: %+v", out.Name, out)
		}
	}
}

func TestGoldenLines(t *testing.T) {
	t.Parallel()

	made := vectors(t).Made

	for _, item := range made {
		signed := archives{}
		pkg := packageOf(item.Name, item.Repository, signed.release(t, &item))
		served := &store{files: map[string][]byte{}, fail: ""}

		out := run(t, lister(served, signed), pkg)[0]
		if out.Err != nil || out.Hold != nil {
			t.Fatalf("%s: %v %v", item.Name, out.Err, out.Hold)
		}

		got := string(served.files[cargolist.PackagePath(out.Short)])
		if !strings.HasSuffix(got, "]}\n"+item.Line) {
			t.Errorf("%s: got %s", item.Name, got)
		}
	}
}

func sample(name string) vector {
	short := strings.ReplaceAll(name[strings.LastIndex(name, "/")+1:], "-", "_")

	return vector{
		Name:        name,
		Version:     firstVersion,
		Description: "A sample.",
		Sha256:      "",
		Archive:     "",
		Repository:  "",
		Line:        "",
		LineSha256:  "",
		Files: map[string]string{
			rootBuild: "load(\"@rattle//bazel:rules.bzl\", \"rattle_library\")\n" +
				"rattle_library(\n    name = \"" + short + "\",\n    deps = [\"@rattle//library/std\"],\n)\n",
			"src/lib.rt": "pub fn f() {}\n",
		},
	}
}

func TestYankAndUnyank(t *testing.T) {
	t.Parallel()

	signed := archives{}
	item := sample("github.com/someone/thing")
	pkg := packageOf(item.Name, "", signed.release(t, &item))
	served := &store{files: map[string][]byte{}, fail: ""}
	list := lister(served, signed)

	run(t, list, pkg)

	file, search := cargolist.PackagePath("someone__thing"), "search.json"
	first := bytes.Clone(served.files[file])

	pkg.Releases[0].Yanked, pkg.Releases[0].Reason = true, " broken\nproof "
	if out := run(t, list, pkg)[0]; out.Marks != 1 || out.Err != nil {
		t.Fatalf("yank: %+v", out)
	}

	yanked := `{"t":"yank","vers":"1.0.0","reason":"broken proof"}` + "\n"
	if string(served.files[file]) != string(first)+yanked ||
		!bytes.Contains(served.files[search], []byte(`"yanked":true`)) {
		t.Fatalf("yank: %s %s", served.files[file], served.files[search])
	}

	pkg.Releases[0].Yanked = false
	if out := run(t, list, pkg)[0]; out.Marks != 1 || out.Err != nil {
		t.Fatalf("unyank: %+v", out)
	}

	if !bytes.HasSuffix(served.files[file], []byte(`{"t":"unyank","vers":"1.0.0"}`+"\n")) ||
		!bytes.Contains(served.files[search], []byte(`"yanked":false`)) {
		t.Fatalf("unyank: %s", served.files[file])
	}

	pkg.Quarantined = true
	run(t, list, pkg)

	if !bytes.Contains(served.files[file], []byte("quarantined on Rattlery")) {
		t.Fatalf("quarantine: %s", served.files[file])
	}
}

func TestRefusedInput(t *testing.T) {
	t.Parallel()

	signed := archives{}
	item := sample("github.com/someone/thing")
	good := signed.release(t, &item)

	changed := bytes.Clone(signed[good.SHA256])
	changed[len(changed)/3]++

	other := sample("github.com/else/thing")
	elsewhere := signed.release(t, &other)

	for _, test := range []struct { //nolint:govet // reads in this order
		name    string
		fail    string
		release cargolist.Release
		signed  archives
	}{
		{"changed byte", "", good, archives{good.SHA256: changed}},
		{"other address", "", elsewhere, signed},
		{"another entry", "", cargolist.Release{
			Version: good.Version, SHA256: good.SHA256, Reason: "", Entry: elsewhere.Entry, Yanked: false,
		}, signed},
		{"read error", cargolist.PackagePath("someone__thing"), good, signed},
	} {
		served := &store{files: map[string][]byte{}, fail: test.fail}
		out := run(t, lister(served, test.signed), packageOf(item.Name, "", test.release))[0]

		if out.Err == nil || out.Added != "" ||
			len(served.files[cargolist.PackagePath("someone__thing")]) != 0 {
			t.Errorf("%s: %+v", test.name, out)
		}
	}
}

func TestLostFile(t *testing.T) {
	t.Parallel()

	signed := archives{}
	item := sample("github.com/someone/thing")
	pkg := packageOf(item.Name, "", signed.release(t, &item))
	served := &store{files: map[string][]byte{}, fail: ""}
	list := lister(served, signed)

	run(t, list, pkg)
	delete(served.files, cargolist.PackagePath("someone__thing"))
	before := maps.Clone(served.files)

	if out := run(t, list, pkg)[0]; out.Err == nil {
		t.Errorf("%+v", out)
	}

	if !maps.EqualFunc(before, served.files, bytes.Equal) {
		t.Error("written")
	}
}

func TestHeld(t *testing.T) {
	t.Parallel()

	for _, test := range []struct { //nolint:govet // reads in this order
		change func(*vector)
		deps   []manifest.Dep
		row    cargolist.Row
	}{
		{func(*vector) {}, []manifest.Dep{{
			Manifest: "sha256:" + strings.Repeat("0", 64), Name: "github.com/a/b", Version: "1.0.0",
		}}, cargolist.RowNeedsPackage},
		{func(v *vector) { v.Files["BUILD.bazel"] = "rattle_binary(name = \"x\")\n" }, nil, cargolist.RowLibrary},
		{func(v *vector) { v.Files["BUILD.bazel"] += "genrule(cmd = CMD)\n" }, nil, cargolist.RowBuildFile},
		{func(v *vector) { v.Files["src/lib.rt"] = "include_str!(\"words.txt\")\n" }, nil, cargolist.RowDataFile},
		{func(v *vector) { v.Files[strings.Repeat("a", 65)] = "" }, nil, cargolist.RowFileName},
		{func(v *vector) { v.Version = "1.0.0-rc.1" }, nil, cargolist.RowName},
	} {
		signed := archives{}
		item := sample("github.com/someone/thing")
		test.change(&item)

		release := signed.release(t, &item, test.deps...)
		served := &store{files: map[string][]byte{}, fail: ""}
		out := run(t, lister(served, signed), packageOf(item.Name, "", release))[0]

		if out.Hold == nil || out.Hold.Rule.Row != test.row {
			t.Errorf("want row %v, got %v %v", test.row, out.Hold, out.Err)
		}
	}
}

func TestLookAlikeAndQuarantine(t *testing.T) {
	t.Parallel()

	signed := archives{}
	first, second := sample("github.com/someone/lo"), sample("github.com/someone/l0")
	held := sample("github.com/someone/bad")
	quarantined := packageOf(held.Name, "", signed.release(t, &held))
	quarantined.Quarantined = true

	outcomes := run(t, lister(&store{files: map[string][]byte{}, fail: ""}, signed),
		packageOf(first.Name, "", signed.release(t, &first)),
		packageOf(second.Name, "", signed.release(t, &second)),
		quarantined)

	if outcomes[0].Added == "" || outcomes[1].Hold == nil ||
		outcomes[1].Hold.Rule.Row != cargolist.RowTakenName ||
		outcomes[2].Hold == nil ||
		outcomes[2].Hold.Rule.Row != cargolist.RowQuarantined {
		t.Errorf("%+v", outcomes)
	}
}
