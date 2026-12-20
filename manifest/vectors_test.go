package manifest_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	number      = "(0|[1-9][0-9]*)"
	versionTail = `(-[0-9a-z]+(\.[0-9a-z]+)*)?$`
	refuseText  = "refuse"
	maxManifest = 65536
	maxVersion  = 64
	maxPart     = 2147483647
	sizeCode    = "MANIFEST_SIZE"
	maxOwner    = 39
	maxName     = 64
	maxLicence  = 128
	maxIDs      = 4
	fieldCount  = 9
)

var (
	hashForm    = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
	versionForm = regexp.MustCompile("^" + number + `\.` + number + `\.` + number + versionTail)
	idForm      = regexp.MustCompile("^[0-9A-Za-z][0-9A-Za-z.+-]*$")
	codeRow     = regexp.MustCompile("(?m)^\\| `([A-Z_]+)` \\|")
	constRow    = regexp.MustCompile("(?m)^\\| `(MAX_[A-Z_]+)` \\| (\\d+) \\|")
)

func versionOK(text string) bool {
	if len(text) > maxVersion || !versionForm.MatchString(text) {
		return false
	}

	for part := range strings.FieldsFuncSeq(text, func(r rune) bool { return r == '.' || r == '-' }) {
		if strings.Trim(part, "0123456789") != "" {
			continue
		}

		n, err := strconv.Atoi(part)
		if err != nil || n > maxPart || (len(part) > 1 && part[0] == '0') {
			return false
		}
	}

	return true
}

func canonLooking(raw string) bool {
	var out bytes.Buffer

	if json.Compact(&out, []byte(raw)) != nil || out.String() != raw {
		return false
	}

	return !strings.ContainsFunc(raw, func(r rune) bool { return r < ' ' })
}

func chain() []string {
	return []string{
		sizeCode,
		"NOT_CANONICAL",
		"FORMAT",
		"UNKNOWN_FIELD",
		"CACHE_KEY",
		"DEPS",
		"DESCRIPTION",
		"FILES",
		"LICENSE",
		"NAME",
		"TOOLCHAIN",
		"VERSION",
		"CACHE_KEY",
	}
}

func vectors() fs.FS {
	return os.DirFS("../testdata/manifest")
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

	raw, err := os.ReadFile("../spec/manifest.md")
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

func files(tb testing.TB, dir string) []string {
	tb.Helper()

	entries, err := fs.ReadDir(vectors(), dir)
	if err != nil {
		tb.Fatal(err)
	}

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, strings.TrimSuffix(e.Name(), ".json"))
	}

	return names
}

func TestRefuseVectors(t *testing.T) {
	t.Parallel()

	codes := specCodes(t)
	used := map[string]bool{}
	listed := map[string]bool{}
	pairs := map[[2]string]bool{}

	for _, row := range tsv(t, "refuse.tsv", 4) {
		listed[row[0]] = true
		used[row[1]] = true

		checkRefuseRow(t, row, codes)

		if row[2] == "-" {
			continue
		}

		for other := range strings.SplitSeq(row[2], ",") {
			pairs[[2]string{row[1], other}] = true
		}
	}

	for _, code := range codes {
		if !used[code] {
			t.Errorf("no refuse vector for %s", code)
		}
	}

	for _, name := range files(t, "refuse") {
		if !listed[name] {
			t.Errorf("refuse/%s.json is not in refuse.tsv", name)
		}
	}

	order := chain()
	for i := range len(order) - 1 {
		if !pairs[[2]string{order[i], order[i+1]}] {
			t.Errorf("no input that breaks %s and then %s", order[i], order[i+1])
		}
	}
}

func checkRefuseRow(tb testing.TB, row, codes []string) {
	tb.Helper()

	name, code := row[0], row[1]
	if !slices.Contains(codes, code) {
		tb.Errorf("%s: unknown code %s", name, code)
	}

	raw := readFile(tb, "refuse/"+name+".json")
	if code != "NOT_CANONICAL" && code != sizeCode && !canonLooking(raw) {
		tb.Errorf("%s: canon would refuse it before %s", name, code)
	}

	if (code == sizeCode) != (len(raw) > maxManifest) {
		tb.Errorf("%s: size %d does not fit code %s", name, len(raw), code)
	}

	if row[2] == "-" {
		return
	}

	for other := range strings.SplitSeq(row[2], ",") {
		if !slices.Contains(codes, other) {
			tb.Errorf("%s: unknown code %s", name, other)
		}
	}
}

func checkValidFile(tb testing.TB, name string) {
	tb.Helper()

	raw := readFile(tb, "valid/"+name+".json")

	var doc map[string]any

	if len(raw) > maxManifest || json.Unmarshal([]byte(raw), &doc) != nil ||
		doc["format"] != float64(1) {
		tb.Errorf("%s: not a format 1 manifest within the cap", name)
	}

	key, keyIsString := doc["cache_key"].(string)
	if !keyIsString || !hashForm.MatchString(key) || len(doc) != fieldCount {
		tb.Errorf("%s: cache_key is not a hash or a field is missing", name)
	}

	version, versionIsString := doc["version"].(string)
	if !versionIsString || !versionOK(version) || !canonLooking(raw) {
		tb.Errorf("%s: not canonical or its version breaks the rule", name)
	}
}

func TestValidVectors(t *testing.T) {
	t.Parallel()

	listed := map[string]bool{}

	for _, row := range tsv(t, "valid.tsv", 2) {
		listed[row[0]] = true

		checkValidFile(t, row[0])
	}

	for _, name := range files(t, "valid") {
		if !listed[name] {
			t.Errorf("valid/%s.json is not in valid.tsv", name)
		}
	}
}

func TestValidateVectors(t *testing.T) {
	t.Parallel()

	codes := append(specCodes(t), "-")

	for _, row := range tsv(t, "validate.tsv", 6) {
		if row[1] != "-" {
			readFile(t, "valid/"+row[1]+".json")
		}

		if !slices.Contains(codes, row[4]) || !slices.Contains(codes, row[5]) {
			t.Errorf("%s: unknown code", row[0])
		}

		if row[3] != "-" && !hashForm.MatchString(row[3]) {
			t.Errorf("%s: key is not a hash", row[0])
		}

		if (row[3] != "-") == (row[4] != "-") {
			t.Errorf("%s: CacheKey gives a key or a code, not both", row[0])
		}
	}
}

func TestCacheKeyVectors(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "cachekey.tsv", 4) {
		lines := []string{"rattlery-cache-v1", "toolchain=" + row[0], "source=" + row[1]}

		if row[2] != "-" {
			for dep := range strings.SplitSeq(row[2], ",") {
				lines = append(lines, "dep="+dep)
			}
		}

		text := strings.Join(lines, "\n") + "\n"

		sum := sha256.Sum256([]byte(text))
		if "sha256:"+hex.EncodeToString(sum[:]) != row[3] {
			t.Errorf("key of %q is wrong", row[:3])
		}
	}
}

func TestHashVectors(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "hash.tsv", 4) {
		switch row[0] {
		case "hash":
			input, err := hex.DecodeString(strings.TrimPrefix(row[1], "-"))
			if err != nil {
				t.Fatal(err)
			}

			sum := sha256.Sum256(input)
			if "sha256:"+hex.EncodeToString(sum[:]) != row[2] {
				t.Errorf("%s: wrong hash", row[3])
			}
		case "parse":
			if hashForm.MatchString(row[1]) != (row[2] == "ok") {
				t.Errorf("%s: %q does not fit %s", row[3], row[1], row[2])
			}
		default:
			t.Errorf("unknown hash line kind %q", row[0])
		}
	}
}

func TestOrderVectors(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "order.tsv", 3) {
		want, err := strconv.Atoi(row[2])
		if err != nil || want < -1 || want > 1 || (row[0] == row[1]) != (want == 0) {
			t.Errorf("bad order line %q", row)
		}

		for _, text := range row[:2] {
			if !versionOK(text) {
				t.Errorf("%q is not a version", text)
			}
		}
	}
}

func TestVersionVectors(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "version.tsv", 3) {
		if row[1] != "ok" && row[1] != refuseText {
			t.Errorf("bad line %q", row)
		}

		if (row[1] == "ok") != versionOK(row[0]) {
			t.Errorf("%q does not fit %s", row[0], row[1])
		}
	}
}

func TestNameVectors(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "names.tsv", 5) {
		switch row[1] {
		case "ok":
			if row[2]+"/"+row[3] != row[0] || len(row[2]) > maxOwner || len(row[3]) > maxName {
				t.Errorf("bad name line %q", row)
			}
		case refuseText:
			if row[2] != "-" || row[3] != "-" {
				t.Errorf("bad name line %q", row)
			}
		default:
			t.Errorf("bad name line %q", row)
		}
	}
}

func TestSkeletonVectors(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "skeleton.tsv", 2) {
		if row[1] == "" || strings.ContainsAny(row[1], "-01i") || strings.Contains(row[1], "rn") ||
			strings.Contains(row[1], "vv") && !strings.Contains(row[0], "vvv") {
			t.Errorf("%q is not a skeleton", row)
		}
	}
}

func licenceIDs(tb testing.TB) []string {
	tb.Helper()

	data, err := os.ReadFile("testdata/licences.txt")
	if err != nil {
		tb.Fatal(err)
	}

	raw := string(data)
	if !strings.HasSuffix(raw, "\n") || strings.HasSuffix(raw, "\n\n") {
		tb.Error("licences.txt must end with exactly one line feed")
	}

	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	if !strings.HasPrefix(lines[0], "SPDX License List ") {
		tb.Fatal("licences.txt does not name its list")
	}

	ids := lines[1:]
	if !slices.IsSorted(ids) || len(slices.Compact(slices.Clone(ids))) != len(ids) {
		tb.Error("licences.txt is not sorted and unique")
	}

	for _, id := range ids {
		if !idForm.MatchString(id) {
			tb.Errorf("bad identifier %q", id)
		}
	}

	return ids
}

func TestLicenceVectors(t *testing.T) {
	t.Parallel()

	ids := licenceIDs(t)

	for _, row := range tsv(t, "licence.tsv", 3) {
		if row[1] != "ok" && row[1] != refuseText {
			t.Errorf("bad line %q", row)
		}

		if (row[1] == "ok") != licenceOK(row[0], ids) {
			t.Errorf("%q does not fit %s", row[0], row[1])
		}
	}
}

func licenceOK(text string, ids []string) bool {
	if len(text) > maxLicence {
		return false
	}

	parts := strings.Split(text, " OR ")
	if len(parts) == 1 {
		parts = strings.Split(text, " AND ")
	}

	if len(parts) > maxIDs {
		return false
	}

	for _, part := range parts {
		if !slices.Contains(ids, part) {
			return false
		}
	}

	return true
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
}
