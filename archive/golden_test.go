package archive_test

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/archive"
	"github.com/rattlery/core/manifest"
)

const (
	windowsOS    = "windows"
	absentTarget = "absent"
)

type fault string

func (f fault) Error() string { return string(f) }

const boom fault = "boom"

func noStats(s archive.Stats) bool { return s.Entries == 0 && s.Bytes == 0 }

type countWriter struct{ n int64 }

func (c *countWriter) Write(p []byte) (int, error) {
	c.n += int64(len(p))

	return len(p), nil
}

func statedSize(tb testing.TB, text string, length int) int64 {
	tb.Helper()

	if text == sameLength {
		return int64(length)
	}

	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		tb.Fatal(err)
	}

	return n
}

func TestGoldenValid(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "valid.tsv", 6) {
		raw := []byte(readFile(t, "valid/"+row[0]+".tar"))

		hash, stats, err := archive.Validate(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			t.Errorf("%s: %v", row[0], err)

			continue
		}

		entries, total := statedSize(t, row[3], 0), statedSize(t, row[4], 0)

		if hash != row[2] || hash != manifest.Hash(raw) ||
			stats != (archive.Stats{Entries: entries, Bytes: total}) {
			t.Errorf("%s: got %s %+v, want %s %s %s", row[0], hash, stats, row[2], row[3], row[4])
		}
	}
}

func checkRefused(t *testing.T, name string, raw []byte, stated int64, code string) {
	t.Helper()

	hash, stats, err := archive.Validate(bytes.NewReader(raw), stated)
	if code == okText {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}

		return
	}

	if !codeIs(err, code) || hash != "" || !noStats(stats) {
		t.Errorf("%s: got %q %+v %v, want %s", name, hash, stats, err, code)
	}
}

func TestGoldenRefuse(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "refuse.tsv", 5) {
		raw := []byte(readFile(t, "refuse/"+row[0]+".tar"))
		checkRefused(t, row[0], raw, statedSize(t, row[1], len(raw)), row[2])
	}

	for _, row := range tsv(t, "fuzz.tsv", 3) {
		raw := []byte(readFile(t, "fuzz/"+row[0]+".tar"))
		checkRefused(t, row[0], raw, statedSize(t, row[1], len(raw)), row[2])
	}
}

func TestGoldenGenerated(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "generated.tsv", 7) {
		raw := generate(t, row[1])
		if manifest.Hash(raw) != row[5] {
			t.Fatalf("%s: the recipe gives %s, not %s", row[0], manifest.Hash(raw), row[5])
		}

		stated := statedSize(t, row[2], len(raw))
		checkRefused(t, row[0], raw, stated, row[3])

		if row[3] != okText || strings.ContainsRune(row[1], '+') {
			continue
		}

		var out bytes.Buffer

		err := archive.Write(&out, recipeTree(t, row[1]))
		if err != nil || !bytes.Equal(out.Bytes(), raw) {
			t.Errorf("%s: Write gives %v and other bytes", row[0], err)
		}
	}
}

func contentNode(
	t *testing.T,
	spec string,
	mode fs.FileMode,
) node {
	t.Helper()

	switch kindText, rest, _ := strings.Cut(spec, ":"); kindText {
	case "text":
		return fileNode(strings.ReplaceAll(rest, "\\n", "\n"), mode)
	case "fill":
		char, count, _ := strings.Cut(rest, ":")

		n, err := strconv.ParseInt(count, 10, 64)
		if err != nil || len(char) != 1 {
			t.Fatalf("bad content %q", spec)
		}

		out := sizedNode(n)
		out.fill = char[0]

		out.mode = mode

		return out
	}

	t.Fatalf("bad content %q", spec)

	return dirNode()
}

func TestGoldenWrite(t *testing.T) {
	t.Parallel()

	trees := writeTrees(t)

	for name, files := range trees {
		var out bytes.Buffer

		err := archive.Write(&out, files)
		if err != nil {
			t.Errorf("%s: %v", name, err)

			continue
		}

		if out.String() != readFile(t, "valid/"+name+".tar") {
			t.Errorf("%s: Write gives other bytes than the archive", name)
		}

		_, _, err = archive.Validate(&out, int64(out.Len()))
		if err != nil {
			t.Errorf("%s: Validate refuses what Write wrote: %v", name, err)
		}
	}
}

func refuseNode(t *testing.T, kindText, size string) node {
	t.Helper()

	made := fileNode("", fileBits)

	if size != "" {
		count, err := strconv.ParseInt(size, 10, 64)
		if err != nil {
			t.Fatal(err)
		}

		made = sizedNode(count)
	}

	switch kindText {
	case "f":
	case "d":
		made = dirNode()
	case "l":
		made.mode = os.ModeSymlink | execBits
	default:
		t.Fatalf("bad kind %q", kindText)
	}

	return made
}

func refuseTree(t *testing.T, entries string) *tree {
	t.Helper()

	files := newTree()

	for entry := range strings.SplitSeq(entries, ",") {
		kindText, rest, _ := strings.Cut(entry, ":")
		if kindText == "dirs" || kindText == "chains" {
			sub := recipeTree(t, entry)

			for name, n := range sub.nodes {
				if name != "." {
					files.nodes[name] = n
				}
			}

			files.kids = mergeKids(files.kids, sub.kids)

			continue
		}

		name, size, _ := strings.Cut(rest, "@")
		files.add(name, refuseNode(t, kindText, size))
	}

	return files
}

func mergeKids(into, from map[string][]string) map[string][]string {
	for dir, names := range from {
		into[dir] = append(into[dir], names...)
	}

	return into
}

func TestGoldenWriteRefuse(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "write-refuse.tsv", 4) {
		var out countWriter

		err := archive.Write(&out, refuseTree(t, row[1]))
		if !codeIs(err, row[2]) || out.n != 0 {
			t.Errorf("%s: got %v after %d bytes, want %s before any", row[0], err, out.n, row[2])
		}
	}
}

type paths struct{ parent, target string }

func extractTarget(t *testing.T, before string) paths {
	t.Helper()

	dir := t.TempDir()

	switch before {
	case absentTarget:
		return paths{parent: dir, target: filepath.Join(dir, "out")}
	case "file":
		write(t, filepath.Join(dir, "out"), "x")
	case "dir":
		mkdir(t, filepath.Join(dir, "out"))
	case "link":
		mkdir(t, filepath.Join(dir, "empty"))

		err := os.Symlink(filepath.Join(dir, "empty"), filepath.Join(dir, "out"))
		if err != nil {
			t.Skipf("no symbolic links here: %v", err)
		}
	case "no-parent":
		return paths{parent: dir, target: filepath.Join(dir, "missing", "out")}
	case "parent-file":
		write(t, filepath.Join(dir, "plain"), "x")

		return paths{parent: dir, target: filepath.Join(dir, "plain", "out")}
	default:
		t.Fatalf("bad state %q", before)
	}

	return paths{parent: dir, target: filepath.Join(dir, "out")}
}

func names(t *testing.T, dir string) []string {
	t.Helper()

	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	out := make([]string, 0, len(list))
	for _, e := range list {
		out = append(out, e.Name())
	}

	return out
}

func write(t *testing.T, name, text string) {
	t.Helper()

	err := os.WriteFile(name, []byte(text), 0o600)
	if err != nil {
		t.Fatal(err)
	}
}

func mkdir(t *testing.T, name string) {
	t.Helper()

	err := os.Mkdir(name, 0o700)
	if err != nil {
		t.Fatal(err)
	}
}

func TestGoldenExtract(t *testing.T) {
	t.Parallel()

	for i, row := range tsv(t, "extract.tsv", 7) {
		t.Run(strconv.Itoa(i)+"-"+row[0], func(t *testing.T) {
			t.Parallel()

			raw := []byte(readFile(t, row[0]+".tar"))
			hashes := map[string]string{
				"own":       manifest.Hash(raw),
				"other":     manifest.Hash([]byte("other")),
				"malformed": "sha256:abc",
			}

			target := extractTarget(t, row[3])
			dir, into := target.parent, target.target
			before := names(t, dir)

			stats, err := archive.Extract(
				bytes.NewReader(raw),
				statedSize(t, row[1], len(raw)),
				hashes[row[2]],
				into,
			)
			checkResult(t, row[4], raw, into, stats, err)

			if row[5] == "unchanged" && !equalNames(before, names(t, dir)) {
				t.Errorf("the folder changed from %v to %v", before, names(t, dir))
			}
		})
	}
}

func checkResult(
	t *testing.T,
	result string,
	raw []byte,
	into string,
	stats archive.Stats,
	err error,
) {
	t.Helper()

	switch result {
	case okText:
		checkTree(t, raw, into, stats, err)
	case "io-error":
		if err == nil || isCode(err) || !noStats(stats) {
			t.Errorf("want a disk error, got %v %+v", err, stats)
		}
	default:
		if !codeIs(err, result) || !noStats(stats) {
			t.Errorf("want %s, got %v %+v", result, err, stats)
		}
	}
}

func equalNames(a, b []string) bool {
	return strings.Join(a, "\x00") == strings.Join(b, "\x00")
}

func checkTree(t *testing.T, raw []byte, into string, stats archive.Stats, err error) {
	t.Helper()

	if err != nil {
		t.Fatal(err)
	}

	_, wantStats, verr := archive.Validate(bytes.NewReader(raw), int64(len(raw)))
	if verr != nil || stats != wantStats {
		t.Errorf("stats %+v, Validate gives %+v %v", stats, wantStats, verr)
	}

	got, want := diskEntries(t, into), tarEntries(t, raw)
	if len(got) != len(want) {
		t.Errorf("the tree holds %d paths, the archive %d", len(got), len(want))
	}

	for name, w := range want {
		w.exec = w.exec && runtime.GOOS != windowsOS

		if got[name] != w {
			t.Errorf("%s: got %+v, want %+v", name, got[name], w)
		}
	}
}

func TestExtractRefusesEveryVector(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "refuse.tsv", 5) {
		raw := []byte(readFile(t, "refuse/"+row[0]+".tar"))
		dir := t.TempDir()

		stats, err := archive.Extract(bytes.NewReader(raw), statedSize(t, row[1], len(raw)),
			manifest.Hash(raw), filepath.Join(dir, "out"))
		if !codeIs(err, row[2]) || !noStats(stats) || len(names(t, dir)) != 0 {
			t.Errorf(
				"%s: got %v %+v and %v, want %s and an empty folder",
				row[0],
				err,
				stats,
				names(t, dir),
				row[2],
			)
		}
	}
}

func writeTrees(t *testing.T) map[string]*tree {
	t.Helper()

	trees := map[string]*tree{}
	modes := map[string]fs.FileMode{"f": fileBits, "x": execBits}

	for _, row := range tsv(t, "write.tsv", 4) {
		if trees[row[0]] == nil {
			trees[row[0]] = newTree()
		}

		switch row[1] {
		case "d":
			trees[row[0]].add(row[2], dirNode())
		case "f", "x":
			trees[row[0]].add(row[2], contentNode(t, row[3], modes[row[1]]))
		case "-":
		default:
			t.Fatalf("write.tsv: kind %q", row[1])
		}
	}

	return trees
}
