package canon_test

import (
	"io/fs"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

const (
	maxInput    = 1048576
	listColumns = 6
	bomText     = "\xef\xbb\xbf"
	spaceBytes  = " \t\r\n"
)

var (
	codeRow   = regexp.MustCompile("(?m)^\\| `([A-Z0-9_]+)` \\|")
	repeatRef = regexp.MustCompile(`^repeat:[0-9a-f]{2}:(\d+)$`)
)

type refusal struct {
	file    string
	code    string
	readers []string
}

func vectors() fs.FS {
	return os.DirFS("../testdata/canon")
}

func specCodes(tb testing.TB) map[string]bool {
	tb.Helper()

	raw, err := os.ReadFile("../spec/canon.md")
	if err != nil {
		tb.Fatal(err)
	}

	codes := map[string]bool{}
	for _, m := range codeRow.FindAllStringSubmatch(string(raw), -1) {
		codes[m[1]] = true
	}

	return codes
}

func readRefusals(tb testing.TB) []refusal {
	tb.Helper()

	raw, err := fs.ReadFile(vectors(), "refuse.tsv")
	if err != nil {
		tb.Fatal(err)
	}

	body, ok := strings.CutSuffix(string(raw), "\n")
	if !ok {
		tb.Fatal("refuse.tsv has no final newline")
	}

	var list []refusal

	for line := range strings.SplitSeq(body, "\n") {
		cols := strings.Split(line, "\t")
		if len(cols) != listColumns {
			tb.Fatalf("want %d columns, got %d in %q", listColumns, len(cols), line)
		}

		list = append(list, refusal{file: cols[0], code: cols[1], readers: cols[2:5]})
	}

	return list
}

func readInput(tb testing.TB, dir, file string) string {
	tb.Helper()

	data, err := fs.ReadFile(vectors(), dir+"/"+file+".json")
	if err != nil {
		tb.Fatal(err)
	}

	return string(data)
}

func jsonNames(tb testing.TB, dir string) []string {
	tb.Helper()

	entries, err := fs.ReadDir(vectors(), dir)
	if err != nil || len(entries) == 0 {
		tb.Fatalf("no inputs in %s: %v", dir, err)
	}

	names := make([]string, 0, len(entries))

	for _, entry := range entries {
		name, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok {
			tb.Errorf("%s/%s is not a .json file", dir, entry.Name())
		}

		names = append(names, name)
	}

	return names
}

func TestRefusalCodes(t *testing.T) {
	t.Parallel()

	codes := specCodes(t)
	used := map[string]bool{}

	for _, item := range readRefusals(t) {
		if !codes[item.code] {
			t.Errorf("%s: unknown code %q", item.file, item.code)
		}

		used[item.code] = true
	}

	for code := range codes {
		if !used[code] {
			t.Errorf("code %s has no refused input", code)
		}
	}
}

func TestRefusalFiles(t *testing.T) {
	t.Parallel()

	listed := map[string]bool{}

	for _, item := range readRefusals(t) {
		if listed[item.file] {
			t.Errorf("%s listed twice", item.file)
		}

		listed[item.file] = true

		for _, reader := range item.readers {
			if reader != "ok" && reader != "err" && reader != "-" {
				t.Errorf("%s: bad reader column %q", item.file, reader)
			}
		}

		checkRefusal(t, item)
	}

	for _, name := range jsonNames(t, "refuse") {
		if !listed[name] {
			t.Errorf("refuse/%s is not listed", name)
		}
	}
}

func checkRefusal(t *testing.T, item refusal) {
	t.Helper()

	if ref := repeatRef.FindStringSubmatch(item.file); ref != nil {
		checkRepeat(t, item, ref[1])

		return
	}

	data := readInput(t, "refuse", item.file)

	switch item.code {
	case "EMPTY":
		if data != "" {
			t.Errorf("%s: EMPTY input has bytes", item.file)
		}
	case "TOO_LARGE":
		t.Errorf("%s: TOO_LARGE must be a repeat entry", item.file)
	case "BAD_UTF8":
		if utf8.ValidString(data) {
			t.Errorf("%s: BAD_UTF8 input is valid UTF-8", item.file)
		}
	default:
		checkDecodable(t, item, data)
	}
}

func checkRepeat(t *testing.T, item refusal, countText string) {
	t.Helper()

	count, err := strconv.Atoi(countText)
	if err != nil || item.code != "TOO_LARGE" || count <= maxInput {
		t.Errorf("%s: a repeat entry must be TOO_LARGE and over the cap", item.file)
	}
}

func checkDecodable(t *testing.T, item refusal, data string) {
	t.Helper()

	if data == "" || len(data) > maxInput || !utf8.ValidString(data) {
		t.Errorf("%s: input must be non-empty, within the cap and valid UTF-8", item.file)
	}

	if strings.HasPrefix(data, bomText) != (item.code == "BOM") {
		t.Errorf("%s: a byte order mark belongs to BOM inputs only", item.file)
	}
}

func TestValidInputs(t *testing.T) {
	t.Parallel()

	for _, name := range jsonNames(t, "valid") {
		data := readInput(t, "valid", name)

		if data == "" || len(data) > maxInput {
			t.Errorf("%s: length %d is outside the cap", name, len(data))

			continue
		}

		if !utf8.ValidString(data) || strings.HasPrefix(data, bomText) {
			t.Errorf("%s: not plain UTF-8", name)
		}

		if strings.ContainsAny(data[:1]+data[len(data)-1:], spaceBytes) {
			t.Errorf("%s: whitespace at an end", name)
		}
	}
}
