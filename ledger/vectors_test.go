package ledger_test

import (
	"encoding/json"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/manifest"
)

const (
	sourceHead = "# source: "
	columnHead = "# columns: "
	maxEntry   = 2048
)

func kinds() []string {
	return []string{
		"owner", "key", "bind", "cancel", "policy", "publish", "recheck",
		"label", "withdraw", "quarantine", "advisory", "release", "order", "seal",
	}
}

func codes() []string {
	return []string{
		"no_right", "no_op", "name_taken", "version_exists", "blocked",
		"bad_target", "bad_link", "replayed", "later", "bad_version",
	}
}

func vectors() fs.FS { return os.DirFS("../testdata/ledger") }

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

	spec, err := os.ReadFile("../spec/ledger.md")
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

func TestFindingsHoldEachCodeOnceInItsCase(t *testing.T) {
	t.Parallel()

	seen := map[string]bool{}

	for _, row := range table(t, "findings.tsv").rows {
		if !slices.Contains(codes(), row[0]) || seen[row[0]] {
			t.Errorf("code %q is unknown or repeated", row[0])
		}

		seen[row[0]] = true

		if !strings.Contains(read(t, "replay/"+row[1]+".want"), "\"code\": \""+row[0]+"\"") {
			t.Errorf("case %s does not show %s", row[1], row[0])
		}
	}

	if len(seen) != len(codes()) {
		t.Errorf("findings.tsv holds %d codes, want %d", len(seen), len(codes()))
	}
}

func TestSpecListsEveryCode(t *testing.T) {
	t.Parallel()

	spec, err := os.ReadFile("../spec/ledger.md")
	if err != nil {
		t.Fatal(err)
	}

	for _, code := range codes() {
		if !strings.Contains(string(spec), "| "+code+" |") {
			t.Errorf("%s is not in the Findings table", code)
		}
	}
}

func TestReplayFilesAreWellFormed(t *testing.T) {
	t.Parallel()

	for _, row := range table(t, "cases.tsv").rows {
		raw := read(t, "replay/"+row[0]+".replay")
		if !strings.HasPrefix(raw, sourceHead) {
			t.Errorf("%s: no source line", row[0])
		}

		var last int

		for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n")[1:] {
			cells := strings.SplitN(line, "\t", 5)

			switch cells[0] {
			case "asof", "role", "files", "opening", "block":
			case "fact":
				last = checkFact(t, row[0], cells, last)
			default:
				t.Errorf("%s: unknown row %q", row[0], line)
			}
		}

		var want wantFile

		err := json.Unmarshal([]byte(read(t, "replay/"+row[0]+".want")), &want)
		if err != nil {
			t.Fatalf("%s: %v", row[0], err)
		}

		for _, finding := range want.Findings {
			if !slices.Contains(codes(), finding.Code) {
				t.Errorf("%s: unknown code %s", row[0], finding.Code)
			}
		}
	}
}

type finding struct {
	Code string `json:"code"`
}

type wantFile struct {
	View     map[string]any `json:"view"`
	Findings []finding      `json:"findings"`
}

func checkFact(tb testing.TB, name string, cells []string, last int) int {
	tb.Helper()

	if len(cells) != 5 {
		tb.Fatalf("%s: fact row has %d cells", name, len(cells))
	}

	var index int

	err := json.Unmarshal([]byte(cells[1]), &index)
	if err != nil || index <= last {
		tb.Errorf("%s: index %q does not rise", name, cells[1])
	}

	if len(cells[4]) > maxEntry {
		tb.Errorf("%s: entry of %d bytes", name, len(cells[4]))
	}

	var entry map[string]any

	err = json.Unmarshal([]byte(cells[4]), &entry)
	if err != nil {
		tb.Fatalf("%s: %v", name, err)
	}

	kind, ok := entry["kind"].(string)
	if !ok || !slices.Contains(kinds(), kind) {
		tb.Errorf("%s: kind %q", name, kind)
	}

	return index
}

func TestSkeletonRowsMatchManifest(t *testing.T) {
	t.Parallel()

	for _, row := range table(t, "skeleton.tsv").rows {
		if got := manifest.Skeleton(row[0]); got != row[1] {
			t.Errorf("%s: skeleton %q, manifest gives %q", row[0], row[1], got)
		}
	}
}

func TestReservedListGrammar(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../spec/reserved.txt")
	if err != nil {
		t.Fatal(err)
	}

	text := string(raw)
	if !strings.HasSuffix(text, "\n") {
		t.Fatal("reserved.txt has no final line feed")
	}

	names := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if !slices.IsSorted(names) {
		t.Error("reserved.txt is not sorted")
	}

	skeletons := map[string]string{}

	for _, name := range names {
		if name == "" || len(name) > 39 {
			t.Errorf("%q is not an owner name", name)
		}

		skeleton := manifest.Skeleton(name)
		if other, ok := skeletons[skeleton]; ok {
			t.Errorf("%s and %s share a skeleton", name, other)
		}

		skeletons[skeleton] = name
	}
}

func TestNameRowsHaveKnownResults(t *testing.T) {
	t.Parallel()

	for _, row := range table(t, "names.tsv").rows {
		if !slices.Contains([]string{"ok", "name_taken", "no_right"}, row[5]) {
			t.Errorf("%s: result %q", row[0], row[5])
		}
	}
}

func TestFoldIsCanonical(t *testing.T) {
	t.Parallel()

	raw := read(t, "fold/roundtrip.fold")

	var fold struct {
		Chains map[string][]json.RawMessage `json:"chains"`
		Root   string                       `json:"root"`
		Format int                          `json:"format"`
	}

	err := json.Unmarshal([]byte(raw), &fold)
	if err != nil {
		t.Fatal(err)
	}

	good := fold.Format == 1 && len(fold.Chains) > 0
	good = good && strings.HasPrefix(fold.Root, "sha256:") && strings.HasSuffix(raw, "}\n")

	if !good {
		t.Errorf("fold is not well formed: %d chains, format %d", len(fold.Chains), fold.Format)
	}
}
