package recheck_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/rattlery/core/archive"
	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/manifest"
	"github.com/rattlery/core/recheck"
)

const (
	greeting      = "hello"
	buildFile     = "MODULE.bazel"
	aFile         = "a.txt"
	oldWorkspace  = "WORKSPACE.bazel"
	admitted      = "admitted"
	holeStatus    = "hole"
	rootBuildFile = "BUILD.bazel"
)

func vectors(tb testing.TB) [][2]string {
	tb.Helper()

	raw, err := os.ReadFile(filepath.Join("..", "testdata", "recheck", "verdict.tsv"))
	if err != nil {
		tb.Fatal(err)
	}

	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) < 3 || !strings.HasPrefix(lines[0], "# source: ") ||
		!strings.HasPrefix(lines[1], "# columns: ") {
		tb.Fatal("verdict.tsv: missing the source and columns header")
	}

	rows := make([][2]string, 0, len(lines))

	for _, line := range lines[2:] {
		name, body, ok := strings.Cut(line, "\t")
		if !ok {
			tb.Fatalf("verdict.tsv: bad row %q", line)
		}

		rows = append(rows, [2]string{name, body})
	}

	return rows
}

func TestVerdictRoundTripsToIdenticalBytes(t *testing.T) {
	t.Parallel()

	for _, row := range vectors(t) {
		verdict, err := recheck.ParseVerdict([]byte(row[1]))
		if err != nil {
			t.Fatalf("%s: parse: %v", row[0], err)
		}

		again, err := verdict.Encode()
		if err != nil {
			t.Fatalf("%s: encode: %v", row[0], err)
		}

		if string(again) != row[1] {
			t.Errorf("%s: got %s want %s", row[0], again, row[1])
		}
	}
}

func TestParseVerdictRefuses(t *testing.T) {
	t.Parallel()

	good := vectors(t)[0][1]
	cases := map[string]string{
		"empty":         "",
		"two values":    good + good,
		"unknown field": strings.Replace(good, "{", `{"extra":1,`, 1),
		"spaced":        strings.Replace(good, `"kind":`, `"kind": `, 1),
		"wrong kind":    strings.Replace(good, `"recheck"`, `"other"`, 1),
		"short hash":    strings.Replace(good, strings.Repeat("a", 64), "aa", 1),
	}

	for name, line := range cases {
		_, err := recheck.ParseVerdict([]byte(line))
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEncodeRefusesNegativeMethod(t *testing.T) {
	t.Parallel()

	verdict := recheck.Verdict{Method: -1} //nolint:exhaustruct_v5 // only the method matters

	_, err := verdict.Encode()
	if !errors.Is(err, recheck.ErrVerdict) {
		t.Fatalf("got %v", err)
	}
}

func packageTar(tb testing.TB, files map[string]string) []byte {
	tb.Helper()

	tree := fstest.MapFS{}
	for name, body := range files {
		//nolint:exhaustruct_v5 // data and mode
		tree[name] = &fstest.MapFile{Data: []byte(body), Mode: 0o644}
	}

	var out bytes.Buffer

	err := archive.Write(&out, tree)
	if err != nil {
		tb.Fatal(err)
	}

	return out.Bytes()
}

func TestUnpackWritesTheTree(t *testing.T) {
	t.Parallel()

	data := packageTar(t, map[string]string{"a/b.txt": greeting})
	dir := filepath.Join(t.TempDir(), "pkg")

	err := recheck.Unpack(data, manifest.Hash(data), dir)
	if err != nil {
		t.Fatal(err)
	}

	//nolint:gosec // the test's own folder
	got, err := os.ReadFile(filepath.Join(dir, "a", "b.txt"))
	if err != nil || string(got) != greeting {
		t.Fatalf("got %q %v", got, err)
	}
}

func escapingTar(tb testing.TB) []byte {
	tb.Helper()

	data := packageTar(tb, map[string]string{"aa/x.txt": "pwned"})
	copy(data, "..")

	const (
		sumAt  = 148
		sumEnd = 156
		block  = 512
	)

	for i := sumAt; i < sumEnd; i++ {
		data[i] = ' '
	}

	sum := 0
	for _, b := range data[:block] {
		sum += int(b)
	}

	copy(data[sumAt:sumEnd], fmt.Sprintf("%06o\x00 ", sum))

	return data
}

func TestUnpackRefusesEscapingPath(t *testing.T) {
	t.Parallel()

	data := escapingTar(t)
	root := t.TempDir()
	dir := filepath.Join(root, "sub", "pkg")

	err := os.Mkdir(filepath.Join(root, "sub"), 0o750)
	if err != nil {
		t.Fatal(err)
	}

	err = recheck.Unpack(data, manifest.Hash(data), dir)
	if !errors.Is(err, archive.CodeBadPath) {
		t.Fatalf("got %v", err)
	}

	_, statErr := os.Stat(filepath.Join(root, "sub", "x.txt"))
	if !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("file escaped: %v", statErr)
	}
}

func TestUnpackRefusesWrongHash(t *testing.T) {
	t.Parallel()

	data := packageTar(t, map[string]string{aFile: "x"})

	err := recheck.Unpack(data, manifest.Hash([]byte("other")), filepath.Join(t.TempDir(), "pkg"))
	if !errors.Is(err, archive.CodeHashMismatch) {
		t.Fatalf("got %v", err)
	}
}

func TestUnpackDropsBuildFiles(t *testing.T) {
	t.Parallel()

	source := t.TempDir()

	for _, name := range []string{
		buildFile, "MODULE.bazel.lock", "WORKSPACE", oldWorkspace, "REPO.bazel", "x.bazelrc",
		".bazelrc", rootBuildFile, "sub/MODULE.bazel",
	} {
		path := filepath.Join(source, filepath.FromSlash(name))

		err := errors.Join(
			os.MkdirAll(filepath.Dir(path), 0o750), os.WriteFile(path, []byte("x"), 0o600),
		)
		if err != nil {
			t.Fatal(err)
		}
	}

	var data bytes.Buffer

	err := archive.Write(&data, os.DirFS(source))
	if err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(t.TempDir(), "pkg")

	err = recheck.Unpack(data.Bytes(), manifest.Hash(data.Bytes()), dir)
	if err != nil {
		t.Fatal(err)
	}

	entries, err := os.ReadDir(dir)

	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}

	if err != nil || !slices.Equal(names, []string{rootBuildFile, claims.AuthorFile, "sub"}) {
		t.Fatalf("got %v %v", names, err)
	}

	_, err = os.Stat(filepath.Join(dir, "sub", buildFile))
	if err != nil {
		t.Fatal(err)
	}
}

func TestUnpackKeepsTheAuthorsDeclarations(t *testing.T) {
	t.Parallel()

	declared := "bazel_dep(name = \"coil\")\n"

	for name, files := range map[string]map[string]string{
		"kept":    {buildFile: declared, "Module.Bazel.Authored": "x"},
		"planted": {"MODULE.bazel.authored": declared},
	} {
		data := packageTar(t, files)
		dir := filepath.Join(t.TempDir(), "pkg")

		err := recheck.Unpack(data, manifest.Hash(data), dir)
		if err != nil {
			t.Fatal(err)
		}

		kept := filepath.Join(dir, claims.AuthorFile)

		got, err := os.ReadFile(kept) //nolint:gosec // the test's own folder
		if name == "kept" && (err != nil || string(got) != declared) ||
			name == "planted" && !errors.Is(err, os.ErrNotExist) {
			t.Error(name, string(got), err)
		}

		_, err = os.Stat(filepath.Join(dir, buildFile))
		if !errors.Is(err, os.ErrNotExist) {
			t.Error(name, err)
		}
	}
}

func TestUnpackedPackageKeepsItsProcessorClaims(t *testing.T) {
	t.Parallel()

	const build = `load("@rattle//bazel:rules.bzl", "rattle_library")
config_setting(name = "avx512", define_values = {"a": "b"})
rattle_library(name = "demo", processor = select({
    "//:avx512": "x86-64-v4+vbmi2+vnni+vpopcntdq",
    "//conditions:default": "",
}))
`

	for what, one := range map[string]struct {
		file    string
		claimed bool
	}{
		"no dependency": {buildFile, true},
		"no file":       {"other.txt", false},
		"only planted":  {claims.AuthorFile, false},
		"a folder":      {buildFile + "/a", false},
		"below":         {"sub/" + buildFile, false},
	} {
		data := packageTar(t, map[string]string{
			rootBuildFile: build,
			rootCode:      "fn one() -> u8 { 1 }\n",
			one.file:      "module(name = \"a\")\n",
		})
		dir := filepath.Join(t.TempDir(), "pkg")

		err := recheck.Unpack(data, manifest.Hash(data), dir)
		if err != nil {
			t.Fatal(what, err)
		}

		_, err = claims.Package(dir)
		if (err == nil) != one.claimed || err != nil && !errors.Is(err, claims.ErrRefused) {
			t.Error(what, err)
		}

		_, err = os.Stat(filepath.Join(dir, buildFile))
		if !errors.Is(err, os.ErrNotExist) {
			t.Error(what, err)
		}
	}
}

func TestUnpackKeepsFoldersWithTheNameOfABuildFile(t *testing.T) {
	t.Parallel()

	data := packageTar(t, map[string]string{
		"workspace/BUILD.bazel": "x",
		"Repo.bazel/a":          "x",
		"my.bazelrc/a":          "x",
		oldWorkspace:            "x",
		"module.bazel/a":        "x",
		".bazelrc/a":            "x",
	})
	dir := filepath.Join(t.TempDir(), "pkg")

	err := recheck.Unpack(data, manifest.Hash(data), dir)
	if err != nil {
		t.Fatal(err)
	}

	for name, kept := range map[string]bool{
		"workspace/BUILD.bazel": true, "Repo.bazel/a": true, "my.bazelrc/a": true, oldWorkspace: false,
		"module.bazel": false, ".bazelrc": false,
	} {
		_, err := os.Stat(filepath.Join(dir, filepath.FromSlash(name)))
		if (err == nil) != kept {
			t.Errorf("%s: got %v, want it kept %v", name, err, kept)
		}
	}
}

func TestParseReport(t *testing.T) {
	t.Parallel()

	got, err := recheck.ParseReport(
		[]byte(`{"declarations":[{"name":"p","status":"admitted"},{"name":"q","status":"hole"}]}`),
	)
	if err != nil || len(got) != 2 ||
		got[0] != (recheck.Status{Name: "p", Status: admitted, Says: "", Scope: "", Covers: "", Statement: ""}) {
		t.Fatalf("got %+v %v", got, err)
	}

	_, err = recheck.ParseReport([]byte("not json"))
	if !errors.Is(err, recheck.ErrReport) {
		t.Fatalf("got %v", err)
	}
}

type fixed []recheck.Status

func (f fixed) Run(context.Context, string) ([]recheck.Status, error) { return f, nil }

func claim(name, status string) claims.Property {
	//nolint:exhaustruct_v5 // name and status
	return claims.Property{Name: name, Status: status}
}

func claimed(names ...string) []claims.Property {
	out := make([]claims.Property, 0, len(names))
	for _, name := range names {
		out = append(out, claim(name, "proved"))
	}

	return out
}

func check(
	t *testing.T,
	run recheck.Runner,
	want []claims.Property,
) (recheck.Outcome, []recheck.Property, error) {
	t.Helper()

	statuses, err := run.Run(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}

	out, props, err := recheck.Check(want, statuses)
	if err != nil {
		return out, props, fmt.Errorf("check: %w", err)
	}

	return out, props, nil
}

func TestCheckMatchWhenAllProved(t *testing.T) {
	t.Parallel()

	run := fixed{
		{Name: "a", Status: admitted, Says: "", Scope: "", Covers: "", Statement: ""},
		{Name: "b", Status: acceptedState, Says: "", Scope: "", Covers: "", Statement: ""},
	}

	out, props, err := check(t, run, claimed("a", "b"))
	if err != nil || out != recheck.Match || !recheck.AllProved(props) {
		t.Fatalf("got %v %+v %v", out, props, err)
	}
}

func TestCheckDiffersWhenAClaimedPropertyIsMissing(t *testing.T) {
	t.Parallel()

	run := fixed{{Name: "a", Status: admitted, Says: "", Scope: "", Covers: "", Statement: ""}}

	out, props, err := check(t, run, claimed("a", "b"))
	if err != nil || out != recheck.Differ || recheck.AllProved(props) {
		t.Fatalf("got %v %+v %v", out, props, err)
	}
}

func TestCheckIgnoresUnclaimedAndUnprovedClaims(t *testing.T) {
	t.Parallel()

	want := []claims.Property{claim("a", "assumed"), claim("b", "proved")}

	out, _, err := check(
		t,
		fixed{
			{Name: "b", Status: admitted, Says: "", Scope: "", Covers: "", Statement: ""},
			{Name: "z", Status: admitted, Says: "", Scope: "", Covers: "", Statement: ""},
		},
		want,
	)
	if err != nil || out != recheck.Match {
		t.Fatalf("got %v %v", out, err)
	}
}

func TestCompareErrorsOnOtherNames(t *testing.T) {
	t.Parallel()

	_, err := recheck.Compare(claimed("a", "b"), []recheck.Property{{Name: "a", Proved: true}})
	if !errors.Is(err, recheck.ErrVerdict) {
		t.Fatalf("got %v", err)
	}
}

func TestAllProvedNeedsAProperty(t *testing.T) {
	t.Parallel()

	if recheck.AllProved(nil) {
		t.Fatal("no properties counted as proved")
	}
}

func TestDrops(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name        string
		isDir, want bool
	}{
		{name: buildFile, isDir: false, want: true},
		{name: "Module.Bazel", isDir: true, want: true},
		{name: claims.AuthorFile, isDir: false, want: true},
		{name: oldWorkspace, isDir: false, want: true},
		{name: "user.bazelrc", isDir: false, want: true},
		{name: "ci.bazelrc", isDir: true, want: false},
		{name: "workspace", isDir: true, want: false},
		{name: "defs.bzl", isDir: false, want: false},
		{name: "tools", isDir: true, want: false},
	} {
		if recheck.Drops(test.name, test.isDir) != test.want {
			t.Error(test.name, test.isDir)
		}
	}
}
