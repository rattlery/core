package translog_test

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	kindReleaseText = "release"
	kindSealText    = "seal"
	okWant          = "ok"
	sourceHead      = "# source: "
	columnHead      = "# columns: "
	maxEntry        = 2048
)

func kinds() []string {
	return []string{
		"owner", "key", "bind", "cancel", "policy", "publish", "recheck",
		"label", "withdraw", "quarantine", "advisory", kindReleaseText, "order", kindSealText,
	}
}

func codes() []string {
	return []string{
		"bad_entry", "bad_statement", "bad_note", "bad_proof", "fork", "rollback", "time_fell",
		"time_ahead", "bad_seal", "bad_start", "seal_far", "bad_status", "bad_chain",
		"index_stale", "clock_unsynced", "clock_behind",
	}
}

func vectors() fs.FS { return os.DirFS("../testdata/log") }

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

func TestConstantsMatchSpec(t *testing.T) {
	t.Parallel()

	spec, err := os.ReadFile("../spec/log.md")
	if err != nil {
		t.Fatal(err)
	}

	rows := table(t, "constants.tsv").rows

	for _, row := range rows {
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

func TestEntryFilesHaveKindsAndFitTheCap(t *testing.T) {
	t.Parallel()

	for _, kind := range kinds() {
		for _, name := range []string{"entry/" + kind + ".json", "entry/" + kind + ".largest.json"} {
			raw := read(t, name)
			if len(raw) > maxEntry {
				t.Errorf("%s is %d bytes", name, len(raw))
			}

			var entry map[string]any

			err := json.Unmarshal([]byte(raw), &entry)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}

			if entry["kind"] != kind {
				t.Errorf("%s: kind %v", name, entry["kind"])
			}
		}
	}
}

func TestErrorsHoldEveryCodeOnce(t *testing.T) {
	t.Parallel()

	rows := table(t, "errors.tsv").rows

	got := make([]string, 0, len(rows))

	for _, row := range rows {
		got = append(got, row[0])

		_, err := fs.Stat(vectors(), row[2])
		if err != nil {
			t.Errorf("%s: %v", row[0], err)
		}
	}

	if !slices.Equal(got, codes()) {
		t.Errorf("codes %v", got)
	}
}

func resultColumn(columns []string) int {
	last := slices.Index(columns, "want")
	if last < 0 {
		last = slices.Index(columns, "result")
	}

	return last
}

func checkTable(t *testing.T, name string) {
	t.Helper()

	known := append(codes(), okWant)
	data := table(t, name)
	last := resultColumn(data.columns)

	for _, row := range data.rows {
		if last >= 0 && !slices.Contains(known, row[last]) && !isNumber(row[last]) {
			t.Errorf("%s: result %q is not a code", name, row[last])
		}
	}
}

func TestEveryTableParsesAndNamesKnownResults(t *testing.T) {
	t.Parallel()

	err := fs.WalkDir(vectors(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() || path.Ext(name) != ".tsv" || name == "sigs.tsv" {
			return walkErr
		}

		checkTable(t, name)

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func isNumber(text string) bool {
	_, err := strconv.ParseInt(text, 10, 64)

	return err == nil
}

func TestWitnessCasesAreWhole(t *testing.T) {
	t.Parallel()

	cases, err := fs.ReadDir(vectors(), "witness")
	if err != nil {
		t.Fatal(err)
	}

	if len(cases) == 0 {
		t.Fatal("no witness cases")
	}

	for _, dir := range cases {
		for _, name := range []string{"case.tsv", "log", "status.tsv"} {
			_, statErr := fs.Stat(vectors(), path.Join("witness", dir.Name(), name))
			if statErr != nil {
				t.Errorf("%s: %v", dir.Name(), statErr)
			}
		}

		rows := table(t, path.Join("witness", dir.Name(), "case.tsv")).rows
		if len(rows) != 11 {
			t.Errorf("%s: %d rows in case.tsv", dir.Name(), len(rows))
		}
	}
}

func TestErrorFunctionsAreInTheAPI(t *testing.T) {
	t.Parallel()

	spec, err := os.ReadFile("../spec/log.md")
	if err != nil {
		t.Fatal(err)
	}

	head, _, _ := bytes.Cut(spec, []byte("## Hashing"))
	api := string(head)

	for _, row := range table(t, "errors.tsv").rows {
		if !strings.Contains(api, row[1]+"(") {
			t.Errorf("%s: function %s is not in the API", row[0], row[1])
		}
	}
}

func TestSizesAreInTheSpec(t *testing.T) {
	t.Parallel()

	spec, err := os.ReadFile("../spec/log.md")
	if err != nil {
		t.Fatal(err)
	}

	for _, row := range table(t, "sizes.tsv").rows {
		if !strings.Contains(string(spec), row[1]) {
			t.Errorf("%s: %s is not in the spec", row[0], row[1])
		}
	}
}

func TestSpecWitnessVectorsExist(t *testing.T) {
	t.Parallel()

	spec, err := os.ReadFile("../spec/log.md")
	if err != nil {
		t.Fatal(err)
	}

	seen := map[string]bool{}

	pattern := regexp.MustCompile("witness/([a-z0-9-]+)((?:, [a-z0-9-]+)*)")

	for _, found := range pattern.FindAllStringSubmatch(string(spec), -1) {
		for _, name := range append([]string{found[1]}, strings.Split(strings.TrimPrefix(found[2], ", "), ", ")...) {
			if name == "" || seen[name] {
				continue
			}

			seen[name] = true

			_, statErr := fs.Stat(vectors(), path.Join("witness", name, "case.tsv"))
			if statErr != nil {
				t.Errorf("witness/%s: %v", name, statErr)
			}
		}
	}
}
