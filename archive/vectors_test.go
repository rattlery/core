package archive_test

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	block        = 512
	maxEntries   = 100000
	maxFile      = 4294967296
	badHeader    = "BAD_HEADER"
	recipeGroups = 4
	okText       = "ok"
	none         = "-"
	sameLength   = "="
	recipeJunk   = "+junk"
	recipeOver   = "+over"
	badSize      = "BAD_SIZE"
)

var (
	hashForm   = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
	codeRow    = regexp.MustCompile("(?m)^\\| `([A-Z_]+)` \\|")
	constRow   = regexp.MustCompile("(?m)^\\| `(MAX_[A-Z_]+)` \\| (\\d+) \\|")
	recipeForm = regexp.MustCompile(`^(dirs|chains):(\d+)(\+junk|\+over)?$`)

	treeEntry = regexp.MustCompile(`^([fxdl]:[^,@]+(@\d+)?|(dirs|chains):\d+)$`)
	apiCode   = regexp.MustCompile(`(?m)^\s+Code\w+\s+Code = "([A-Z_]+)"$`)
)

func vectors() fs.FS {
	return os.DirFS("../testdata/archive")
}

func readFile(tb testing.TB, name string) string {
	tb.Helper()

	raw, err := fs.ReadFile(vectors(), name)
	if err != nil {
		tb.Fatal(err)
	}

	return string(raw)
}

func tsv(tb testing.TB, name string, columns int) [][]string {
	tb.Helper()

	body, ok := strings.CutSuffix(readFile(tb, name), "\n")
	if !ok {
		tb.Fatalf("%s has no final newline", name)
	}

	lines := strings.Split(body, "\n")
	if len(lines) < 3 || !strings.HasPrefix(lines[0], "# source: ") ||
		!strings.HasPrefix(lines[1], "# columns: ") {
		tb.Fatalf("%s: missing the source and columns header", name)
	}

	rows := make([][]string, 0, len(lines))

	for _, line := range lines[2:] {
		cols := strings.Split(line, "	")
		if len(cols) != columns {
			tb.Fatalf("%s: want %d columns, got %d in %q", name, columns, len(cols), line)
		}

		rows = append(rows, cols)
	}

	return rows
}

func spec(tb testing.TB, heading string) string {
	tb.Helper()

	raw, err := os.ReadFile("../spec/archive.md")
	if err != nil {
		tb.Fatal(err)
	}

	_, rest, ok := strings.Cut(string(raw), heading+"\n")
	if !ok {
		tb.Fatalf("no section %s", heading)
	}

	body, _, _ := strings.Cut(rest, "\n## ")

	return body
}

func specCodes(tb testing.TB) []string {
	tb.Helper()

	matches := codeRow.FindAllStringSubmatch(spec(tb, "## Codes"), -1)
	codes := make([]string, 0, len(matches))

	for _, m := range matches {
		codes = append(codes, m[1])
	}

	return codes
}

func tarFiles(tb testing.TB, dir string) []string {
	tb.Helper()

	entries, err := fs.ReadDir(vectors(), dir)
	if err != nil {
		tb.Fatal(err)
	}

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, strings.TrimSuffix(e.Name(), ".tar"))
	}

	return names
}

func hashOf(text string) string {
	sum := sha256.Sum256([]byte(text))

	return "sha256:" + hex.EncodeToString(sum[:])
}

func checkListed(tb testing.TB, dir string, listed map[string]bool) {
	tb.Helper()

	for _, name := range tarFiles(tb, dir) {
		if !listed[name] {
			tb.Errorf("%s/%s.tar is not listed", dir, name)
		}
	}
}

func checkStated(tb testing.TB, name, stated string, length int) {
	tb.Helper()

	if stated == sameLength {
		if length%block != 0 && length > 0 {
			tb.Logf("%s: length %d is not a multiple of 512", name, length)
		}

		return
	}

	n, err := strconv.ParseInt(stated, 10, 64)
	if err != nil || n < 0 {
		tb.Errorf("%s: bad stated size %q", name, stated)
	}
}

func chain() []string {
	return []string{
		badSize,
		"TOO_MANY",
		badHeader,
		"BAD_TYPE",
		badHeader,
		"BAD_PATH",
		badHeader,
		"BAD_ORDER",
		"CLASH",
		badSize,
		"TRAILING",
	}
}

func checkValidRow(tb testing.TB, row []string) {
	tb.Helper()

	name := row[0]
	raw := readFile(tb, "valid/"+name+".tar")

	if len(raw)%block != 0 || len(raw) < 2*block || hashOf(raw) != row[2] {
		tb.Errorf("%s: wrong length or hash", name)
	}

	if row[1] != "tar" && row[1] != "hand" {
		tb.Errorf("%s: producer %q", name, row[1])
	}

	for _, text := range row[3:5] {
		checkCount(tb, name, text)
	}
}

func checkCount(tb testing.TB, name, text string) {
	tb.Helper()

	n, err := strconv.Atoi(text)
	if err != nil || n < 0 || n > maxEntries {
		tb.Errorf("%s: bad count %q", name, text)
	}
}

func TestValidVectors(t *testing.T) {
	t.Parallel()

	listed := map[string]bool{}

	for _, row := range tsv(t, "valid.tsv", 6) {
		listed[row[0]] = true

		checkValidRow(t, row)
	}

	checkListed(t, "valid", listed)
}

func TestWriteVectors(t *testing.T) {
	t.Parallel()

	valid := map[string]bool{}
	for _, row := range tsv(t, "valid.tsv", 6) {
		valid[row[0]] = true
	}

	for _, row := range tsv(t, "write.tsv", 4) {
		if !valid[row[0]] {
			t.Errorf("write.tsv names %s, which valid.tsv does not", row[0])
		}

		if !slices.Contains([]string{"f", "x", "d", none}, row[1]) {
			t.Errorf("%s: bad kind %q", row[0], row[1])
		}

		if row[1] != none && !strings.HasPrefix(row[3], "text:") &&
			!strings.HasPrefix(row[3], "fill:") &&
			row[3] != none {
			t.Errorf("%s: bad content %q", row[0], row[3])
		}
	}
}

func TestWriteRefuseVectors(t *testing.T) {
	t.Parallel()

	codes := specCodes(t)

	for _, row := range tsv(t, "write-refuse.tsv", 4) {
		if !slices.Contains(codes, row[2]) {
			t.Errorf("%s: unknown code %s", row[0], row[2])
		}

		for entry := range strings.SplitSeq(row[1], ",") {
			if !treeEntry.MatchString(entry) {
				t.Errorf("%s: bad entry %q", row[0], entry)
			}
		}
	}
}

func checkRefuseRow(tb testing.TB, row, codes []string) {
	tb.Helper()

	raw := readFile(tb, "refuse/"+row[0]+".tar")
	checkStated(tb, row[0], row[1], len(raw))

	if !slices.Contains(codes, row[2]) || (row[3] != none && !slices.Contains(codes, row[3])) {
		tb.Errorf("%s: unknown code", row[0])
	}
}

func TestRefuseVectors(t *testing.T) {
	t.Parallel()

	codes := specCodes(t)
	used := map[string]bool{}
	listed := map[string]bool{}
	pairs := map[[2]string]bool{}

	for _, row := range tsv(t, "refuse.tsv", 5) {
		listed[row[0]] = true
		used[row[2]] = true
		pairs[[2]string{row[2], row[3]}] = true

		checkRefuseRow(t, row, codes)
	}

	for _, row := range tsv(t, "generated.tsv", 7) {
		used[row[3]] = true
		pairs[[2]string{row[3], row[4]}] = true
	}

	for _, code := range codes {
		if !used[code] && code != "HASH_MISMATCH" {
			t.Errorf("no refuse vector for %s", code)
		}
	}

	checkListed(t, "refuse", listed)

	order := chain()
	for i := range len(order) - 1 {
		if !pairs[[2]string{order[i], order[i+1]}] {
			t.Errorf("no input that breaks %s and then %s", order[i], order[i+1])
		}
	}
}

func checkGeneratedRow(tb testing.TB, row, codes []string) {
	tb.Helper()

	recipe := recipeForm.FindStringSubmatch(row[1])
	if len(recipe) != recipeGroups {
		tb.Fatalf("%s: bad recipe %q", row[0], row[1])
	}

	_, err := strconv.ParseInt(row[2], 10, 64)
	if err != nil && row[2] != sameLength {
		tb.Errorf("%s: bad stated size %q", row[0], row[2])
	}

	if !slices.Contains(codes, row[3]) || (row[4] != none && !slices.Contains(codes, row[4])) {
		tb.Errorf("%s: unknown code", row[0])
	}

	if !hashForm.MatchString(row[5]) {
		tb.Errorf("%s: %q is not a hash", row[0], row[5])
	}

	checkRecipeFaults(tb, row, recipe[3])
}

func checkRecipeFaults(tb testing.TB, row []string, suffix string) {
	tb.Helper()

	if (suffix == recipeJunk) != (row[4] == badHeader) {
		tb.Errorf("%s: only the junk recipe breaks a header", row[0])
	}

	if (suffix == recipeOver) != (row[4] == badSize && row[3] == "TOO_MANY") {
		tb.Errorf("%s: only the over recipe overruns after too many", row[0])
	}
}

func TestGeneratedVectors(t *testing.T) {
	t.Parallel()

	codes := append(specCodes(t), okText)

	for _, row := range tsv(t, "generated.tsv", 7) {
		checkGeneratedRow(t, row, codes)
	}
}

func checkExtractRow(tb testing.TB, row, codes []string) {
	tb.Helper()

	raw := readFile(tb, row[0]+".tar")
	checkStated(tb, row[0], row[1], len(raw))

	if !slices.Contains([]string{"own", "other", "malformed"}, row[2]) {
		tb.Errorf("%s: bad hash kind %q", row[0], row[2])
	}

	if !slices.Contains(
		[]string{"absent", "file", "dir", "link", "no-parent", "parent-file"},
		row[3],
	) {
		tb.Errorf("%s: bad target %q", row[0], row[3])
	}

	if !slices.Contains(codes, row[4]) {
		tb.Errorf("%s: unknown result %q", row[0], row[4])
	}

	if (row[4] == "io-error") != (row[3] != "absent") {
		tb.Errorf("%s: only a target that cannot be made gives a disk error", row[0])
	}

	if (row[4] == okText) != (row[5] == "tree") || (row[5] != "tree" && row[5] != "unchanged") {
		tb.Errorf("%s: result %s does not fit %s", row[0], row[4], row[5])
	}
}

func TestExtractVectors(t *testing.T) {
	t.Parallel()

	codes := append(specCodes(t), okText, "io-error")

	for _, row := range tsv(t, "extract.tsv", 7) {
		checkExtractRow(t, row, codes)
	}
}

func TestAPICodes(t *testing.T) {
	t.Parallel()

	matches := apiCode.FindAllStringSubmatch(spec(t, "## API"), -1)
	api := make([]string, 0, len(matches))

	for _, m := range matches {
		api = append(api, m[1])
	}

	listed := specCodes(t)

	slices.Sort(api)
	slices.Sort(listed)

	if !slices.Equal(api, listed) {
		t.Errorf("the Code constants %v are not the Codes table %v", api, listed)
	}
}

func ownerOK(field string, allowed ...string) bool {
	return slices.Contains(allowed, strings.Trim(field, "\x00 "))
}

func idOK(field string) bool {
	n, err := strconv.ParseInt(strings.Trim(field, "\x00 "), 8, 64)

	return err == nil && (n == 0 || n == 1000)
}

func checkOwner(tb testing.TB, name, raw string) {
	tb.Helper()

	for off := 0; off+block <= len(raw); {
		head := raw[off : off+block]
		if strings.Trim(head, "\x00") == "" {
			return
		}

		for _, field := range []string{head[108:116], head[116:124]} {
			if !idOK(field) {
				tb.Errorf("%s: owner id %q", name, field)
			}
		}

		for _, field := range []string{head[265:297], head[297:329]} {
			if !ownerOK(field, "", "root", "user") {
				tb.Errorf("%s: owner name %q", name, field)
			}
		}

		size, err := strconv.ParseInt(strings.Trim(head[124:136], "\x00 "), 8, 64)
		if err != nil {
			return
		}

		off += block + int((size+block-1)/block)*block
	}
}

func TestOwners(t *testing.T) {
	t.Parallel()

	var names []string

	for _, name := range tarFiles(t, "valid") {
		names = append(names, "valid/"+name)
	}

	for _, name := range tarFiles(t, "refuse") {
		if strings.HasPrefix(name, "tar-") {
			names = append(names, "refuse/"+name)
		}
	}

	for _, name := range names {
		checkOwner(t, name, readFile(t, name+".tar"))
	}
}

func TestFuzzVectors(t *testing.T) {
	t.Parallel()

	codes := append(specCodes(t), okText)
	listed := map[string]bool{}

	for _, row := range tsv(t, "fuzz.tsv", 3) {
		listed[row[0]] = true

		raw := readFile(t, "fuzz/"+row[0]+".tar")
		checkStated(t, row[0], row[1], len(raw))

		if !slices.Contains(codes, row[2]) {
			t.Errorf("%s: unknown code %s", row[0], row[2])
		}
	}

	checkListed(t, "fuzz", listed)
}

func TestConstantVectors(t *testing.T) {
	t.Parallel()

	fromSpec := map[string]string{}
	for _, m := range constRow.FindAllStringSubmatch(spec(t, "## Constants"), -1) {
		fromSpec[m[1]] = m[2]
	}

	rows := tsv(t, "constants.tsv", 2)
	if len(rows) != len(fromSpec) {
		t.Errorf("constants.tsv has %d rows, the spec %d", len(rows), len(fromSpec))
	}

	for _, row := range rows {
		if fromSpec[row[0]] != row[1] {
			t.Errorf("%s: %s, the spec says %s", row[0], row[1], fromSpec[row[0]])
		}
	}

	if fromSpec["MAX_ARCHIVE_ENTRIES"] != strconv.Itoa(maxEntries) ||
		fromSpec["MAX_FILE"] != strconv.Itoa(maxFile) {
		t.Error("a constant that the tests rely on has changed")
	}
}
