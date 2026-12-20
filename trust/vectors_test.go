package trust_test

import (
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/canon"
)

const (
	okWant     = "ok"
	moreWant   = "more"
	sourceHead = "# source: "
	columnHead = "# columns: "
)

func codes() []string {
	return []string{
		"bad_root", "bad_role", "bad_trust", "bad_state", "role_rollback",
		"trust_expired", "clock_skew", "time_ahead", "fork", "bad_note", "bad_status",
		"not_found", "unavailable", "root_stale",
	}
}

func vectors() fs.FS { return os.DirFS("../testdata/trust") }

func read(tb testing.TB, name string) string {
	tb.Helper()

	raw, err := fs.ReadFile(vectors(), name)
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

	lines := strings.Split(strings.TrimSuffix(read(tb, name), "\n"), "\n")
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

func column(tb testing.TB, data sheet, name string) int {
	tb.Helper()

	index := slices.Index(data.columns, name)
	if index < 0 {
		tb.Fatalf("no column %s in %v", name, data.columns)
	}

	return index
}

func exists(tb testing.TB, name string) {
	tb.Helper()

	_, err := fs.Stat(vectors(), name)
	if err != nil {
		tb.Errorf("%s: %v", name, err)
	}
}

func TestConstantsMatchSpec(t *testing.T) {
	t.Parallel()

	spec, err := os.ReadFile("../spec/trust.md")
	if err != nil {
		t.Fatal(err)
	}

	for _, row := range table(t, "constants.tsv").rows {
		pattern := regexp.MustCompile("(?m)^\\| " + row[0] + " \\| (\\d+)( s)? \\|")

		found := pattern.FindSubmatch(spec)
		if found == nil {
			t.Fatalf("%s is not in the constants table", row[0])
		}

		if string(found[1]) != row[1] {
			t.Errorf("%s: spec %s, constants.tsv %s", row[0], found[1], row[1])
		}
	}
}

func TestErrorsHoldEveryCodeOnce(t *testing.T) {
	t.Parallel()

	rows := table(t, "errors.tsv").rows
	got := make([]string, 0, len(rows))

	for _, row := range rows {
		got = append(got, row[0])
	}

	if !slices.Equal(got, codes()) {
		t.Errorf("codes %v", got)
	}

	spec, err := os.ReadFile("../spec/trust.md")
	if err != nil {
		t.Fatal(err)
	}

	for _, code := range codes() {
		if !strings.Contains(string(spec), "| "+code+" |") {
			t.Errorf("%s is not in the errors table of the spec", code)
		}
	}
}

func isNumber(text string) bool {
	_, err := strconv.ParseInt(text, 10, 64)

	return err == nil
}

func TestEveryTableParsesAndNamesKnownResults(t *testing.T) {
	t.Parallel()

	known := append(codes(), okWant, moreWant, "bad_proof", "fresh", "stale")

	err := fs.WalkDir(vectors(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() || path.Ext(name) != ".tsv" || name == "sigs.tsv" {
			return walkErr
		}

		data := table(t, name)

		last := slices.Index(data.columns, "want")
		if last < 0 {
			return nil
		}

		for _, row := range data.rows {
			if !slices.Contains(known, row[last]) && !isNumber(row[last]) {
				t.Errorf("%s: result %q is not a code", name, row[last])
			}
		}

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func checkOverrides(t *testing.T, name, cell string) {
	t.Helper()

	if cell == "-" {
		return
	}

	for item := range strings.SplitSeq(cell, ",") {
		if strings.HasPrefix(item, "@") && !strings.Contains(item, "=") {
			continue
		}

		target, file, found := strings.Cut(item, "=")
		if strings.HasPrefix(target, "@") {
			_, target, _ = strings.Cut(target, ":")
		}

		if !found || target == "" {
			t.Errorf("%s: override %q", name, item)

			continue
		}

		if file != "-" && file != "!" {
			exists(t, file)
		}
	}
}

func TestUpdateCasesAreWhole(t *testing.T) {
	t.Parallel()

	data := table(t, "update.tsv")
	if len(data.rows) < 40 {
		t.Fatalf("%d update cases", len(data.rows))
	}

	seen := map[string]bool{}
	want, state := column(t, data, "want"), column(t, data, "state")
	after, over := column(t, data, "want state"), column(t, data, "overrides")

	for _, row := range data.rows {
		if seen[row[0]] {
			t.Errorf("%s twice", row[0])
		}

		seen[row[0]] = true

		exists(t, row[column(t, data, "builtin")])

		for _, cell := range []string{row[state], row[after]} {
			if cell != "-" {
				exists(t, cell)
			}
		}

		if (row[want] == okWant || row[want] == moreWant) != (row[after] != "-") {
			t.Errorf("%s: want state and result disagree", row[0])
		}

		checkOverrides(t, row[0], row[over])
	}
}

func TestEveryTableFileExists(t *testing.T) {
	t.Parallel()

	for name, columns := range map[string][]string{
		"role.tsv":      {"file"},
		"trustjson.tsv": {"file", "root"},
		"load.tsv":      {"state", "builtin"},
		"adopt.tsv":     {"builtin", "saved", "state"},
	} {
		data := table(t, name)

		for _, row := range data.rows {
			for _, col := range columns {
				cell := row[column(t, data, col)]
				if cell == "-" {
					continue
				}

				if col == "root" {
					cell = "trustjson/" + cell + ".json"
				}

				exists(t, cell)
			}
		}
	}
}

func TestGoodFilesAreCanonical(t *testing.T) {
	t.Parallel()

	patterns := []string{
		"update/base/*", "update/want/*", "adopt/*.want.json", "role/*.json",
		"trustjson/valid-*.json", "trustjson/largest.json",
	}

	for _, pattern := range patterns {
		names, err := fs.Glob(vectors(), pattern)
		if err != nil {
			t.Fatal(err)
		}

		for _, name := range names {
			info, statErr := fs.Stat(vectors(), name)
			if statErr != nil || info.IsDir() {
				continue
			}

			_, parseErr := canon.Parse([]byte(read(t, name)), canon.MaxInput)
			if parseErr != nil {
				t.Errorf("%s: %v", name, parseErr)
			}
		}
	}
}

func TestSpecNamesTheVectors(t *testing.T) {
	t.Parallel()

	spec, err := os.ReadFile("../spec/trust.md")
	if err != nil {
		t.Fatal(err)
	}

	names := []string{
		"update.tsv", "load.tsv", "adopt.tsv", "role.tsv", "trustjson.tsv",
		"errors.tsv", "constants.tsv", "keys.tsv", "sigs.tsv",
	}

	for _, name := range names {
		if !strings.Contains(string(spec), name) {
			t.Errorf("%s is not in the spec", name)
		}
	}
}
