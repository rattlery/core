package verify_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/canon"
	"github.com/rattlery/core/verify"
)

const (
	sourceHead = "# source: "
	columnHead = "# columns: "
	limit      = 1 << 20
	tick       = "`"
)

func codes() []string {
	return []string{
		"bad_evidence", "lock_mismatch", "dep_mismatch", verify.CodeTreeLimit, "bad_file",
		"gone", "bad_tombstone", "unseen_stop", "bad_checksums", "bad_format",
		"release_refused", "release_wait",
	}
}

func results() []string {
	return append(codes(), "ok", "stale", "tombstone", "unavailable", "use", "skip",
		"time_ahead", "trust_expired", "refused")
}

func vectors() fs.FS { return os.DirFS("../testdata/read") }

func read(tb testing.TB, name string) []byte {
	tb.Helper()

	raw, err := fs.ReadFile(vectors(), name)
	if err != nil {
		tb.Fatal(err)
	}

	return raw
}

func spec(tb testing.TB) string {
	tb.Helper()

	raw, err := os.ReadFile("../spec/read.md")
	if err != nil {
		tb.Fatal(err)
	}

	return string(raw)
}

type sheet struct {
	columns []string
	rows    [][]string
}

func table(tb testing.TB, name string) sheet {
	tb.Helper()

	lines := strings.Split(strings.TrimSuffix(string(read(tb, name)), "\n"), "\n")
	if !strings.HasPrefix(lines[0], sourceHead) || !strings.HasPrefix(lines[1], columnHead) {
		tb.Fatalf("%s: no source and columns lines", name)
	}

	columns := strings.Split(strings.TrimPrefix(lines[1], columnHead), ", ")
	rows := make([][]string, 0, len(lines)-2)

	for _, line := range lines[2:] {
		cells := strings.Split(line, "\t")
		if len(cells) != len(columns) {
			tb.Fatalf("%s: row %q has %d cells, want %d", name, line, len(cells), len(columns))
		}

		rows = append(rows, cells)
	}

	return sheet{columns, rows}
}

func TestConstantsMatchSpec(t *testing.T) {
	t.Parallel()

	text := spec(t)

	for _, row := range table(t, "constants.tsv").rows {
		pattern := regexp.MustCompile("(?m)^\\| " + row[0] + " \\| (\\d+)( s)? \\|")

		found := pattern.FindStringSubmatch(text)
		if found == nil {
			t.Fatalf("%s is not in the constants table", row[0])
		}

		if found[1] != row[1] {
			t.Errorf("%s: spec %s, constants.tsv %s", row[0], found[1], row[1])
		}
	}
}

func TestErrorsHoldEveryCodeOnce(t *testing.T) {
	t.Parallel()

	rows := table(t, "errors.tsv").rows
	got := make([]string, 0, len(rows))
	text := spec(t)

	for _, row := range rows {
		got = append(got, row[0])

		if !strings.Contains(text, "| "+tick+row[0]+tick+" | "+row[1]+" |") {
			t.Errorf("%s: no row for %s in the error table", row[0], row[1])
		}

		found := false

		for _, line := range table(t, row[2]).rows {
			found = found || line[0] == row[3]
		}

		if !found {
			t.Errorf("%s: no case %s in %s", row[0], row[3], row[2])
		}
	}

	if !slices.Equal(got, codes()) {
		t.Errorf("codes %v", got)
	}
}

func TestEveryTableParsesAndNamesKnownResults(t *testing.T) {
	t.Parallel()

	known := results()
	list := regexp.MustCompile("^[0-9,]+$")

	err := fs.WalkDir(vectors(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() || path.Ext(name) != ".tsv" {
			return walkErr
		}

		data := table(t, name)

		last := slices.Index(data.columns, "want")
		if last < 0 {
			return nil
		}

		for _, row := range data.rows {
			if !slices.Contains(known, row[last]) && !list.MatchString(row[last]) {
				t.Errorf("%s: result %q is not known", name, row[last])
			}
		}

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func checkCanonical(tb testing.TB, name string, raw []byte) {
	tb.Helper()

	val, err := canon.Parse(raw, limit)
	if err != nil {
		tb.Errorf("%s: %v", name, err)

		return
	}

	again, err := canon.Encode(val, limit)
	if err != nil || !bytes.Equal(again, raw) {
		tb.Errorf("%s: not canonical", name)
	}
}

func isJSONFile(name string) bool {
	return strings.HasSuffix(name, ".json") || strings.HasPrefix(name, "tree/cache/") ||
		strings.Contains(name, "/tombstone/")
}

func namesItself(name string, raw []byte) bool {
	sum := sha256.Sum256(raw)

	kept := strings.HasPrefix(name, "tree/cache/") || strings.Contains(name, "/tombstone/")

	return kept || path.Base(name) == hex.EncodeToString(sum[:])
}

func TestTreeFilesAreCanonicalAndNameThemselves(t *testing.T) {
	t.Parallel()

	count := 0

	err := fs.WalkDir(vectors(), "tree", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return walkErr
		}

		count++

		raw := read(t, name)

		if isJSONFile(name) {
			checkCanonical(t, name, raw)
		}

		if strings.Contains(name, "/sha256/") && !namesItself(name, raw) {
			t.Errorf("%s: name is not the hash", name)
		}

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	if count < 10 {
		t.Errorf("%d tree files", count)
	}
}

func TestSealFileIsDecimalDigits(t *testing.T) {
	t.Parallel()

	if !regexp.MustCompile(`^(0|[1-9]\d*)$`).Match(read(t, "tree/log/seal")) {
		t.Error("log/seal is not decimal digits")
	}
}

func TestSpecNamesEveryTable(t *testing.T) {
	t.Parallel()

	text := spec(t)

	entries, err := fs.ReadDir(vectors(), ".")
	if err != nil {
		t.Fatal(err)
	}

	for _, entry := range entries {
		if path.Ext(entry.Name()) == ".tsv" && !strings.Contains(text, tick+entry.Name()+tick) {
			t.Errorf("%s is not in the spec", entry.Name())
		}
	}
}

func TestKeyFilesNameThemselvesByKeyID(t *testing.T) {
	t.Parallel()

	keys, err := fs.Glob(vectors(), "tree/key/*")
	if err != nil || len(keys) != 2 {
		t.Fatalf("keys %v, error %v", keys, err)
	}

	for _, name := range keys {
		raw := read(t, name)
		if len(raw) != 1984 {
			t.Errorf("%s: %d bytes", name, len(raw))
		}

		sum := sha256.Sum256(append([]byte("mldsa65-ed25519\n"), raw...))
		if path.Base(name) != hex.EncodeToString(sum[:]) {
			t.Errorf("%s: name is not the key id", name)
		}
	}
}

func TestHeadsFilesAreNodeOrBucketFiles(t *testing.T) {
	t.Parallel()

	names, err := fs.Glob(vectors(), "tree/heads/sha256/*")
	if err != nil || len(names) != 3 {
		t.Fatalf("heads %v, error %v", names, err)
	}

	node := regexp.MustCompile(`^(sha256:[0-9a-f]+\n)+$`)
	bucket := regexp.MustCompile(`^([^ ]+ \d+ sha256:[0-9a-f]+\n)+$`)
	nodes := 0

	for _, name := range names {
		raw := string(read(t, name))

		if node.MatchString(raw) && strings.Count(raw, "\n") == 256 {
			nodes++

			continue
		}

		if !bucket.MatchString(raw) {
			t.Errorf("%s: neither a node file nor a bucket file", name)
		}
	}

	if nodes != 2 {
		t.Errorf("%d node files", nodes)
	}
}
