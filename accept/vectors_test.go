package accept_test

import (
	"bytes"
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
	maxFactsLine = 512
	maxManifest  = 65536
	rejectText   = "reject "
	acceptText   = "accept "
	errorText    = "error"
	none         = "-"
	lastRule     = 9
	caseColumns  = 7
	ownCodes     = 12
	manifestCode = 14
)

var (
	codeRow    = regexp.MustCompile("(?m)^\\| `([A-Z_]+)` \\|")
	repeatForm = regexp.MustCompile(`^repeat:[0-9a-f]{2}:[1-9]\d*$`)
	lengthLine = regexp.MustCompile(`^(0|[1-9]\d*)$`)
)

func softLabels() []string {
	return []string{"advisory", "disputed", "impersonation", "pending", "stale", "yanked"}
}

func vectors() fs.FS {
	return os.DirFS("../testdata")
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

	body, found := strings.CutSuffix(readFile(tb, "accept/"+name), "\n")
	if !found {
		tb.Fatalf("%s has no final newline", name)
	}

	lines := strings.Split(body, "\n")
	if len(lines) < 3 || !strings.HasPrefix(lines[0], "# source: ") ||
		!strings.HasPrefix(lines[1], "# columns: ") {
		tb.Fatalf("%s: missing the source and columns header", name)
	}

	rows := make([][]string, 0, len(lines))

	for _, line := range lines[2:] {
		cols := strings.Split(line, "\t")
		if len(cols) != columns {
			tb.Fatalf("%s: want %d columns, got %d in %q", name, columns, len(cols), line)
		}

		rows = append(rows, cols)
	}

	return rows
}

func codesOf(tb testing.TB, name string) []string {
	tb.Helper()

	raw, err := fs.ReadFile(os.DirFS("../spec"), name)
	if err != nil {
		tb.Fatal(err)
	}

	_, rest, found := strings.Cut(string(raw), "## Codes\n")
	if !found {
		tb.Fatalf("%s: no section Codes", name)
	}

	body, _, _ := strings.Cut(rest, "\n## ")
	matches := codeRow.FindAllStringSubmatch(body, -1)
	codes := make([]string, 0, len(matches))

	for _, match := range matches {
		codes = append(codes, match[1])
	}

	return codes
}

func knownCodes(tb testing.TB) []string {
	tb.Helper()

	own, manifest := codesOf(tb, "accept.md"), codesOf(tb, "manifest.md")
	if len(own) != ownCodes || len(manifest) != manifestCode {
		tb.Fatalf("want %d codes of accept and %d of manifest, got %d and %d",
			ownCodes, manifestCode, len(own), len(manifest))
	}

	return slices.Concat(own, manifest)
}

type coverage struct {
	codes map[string]bool
	rules map[string]bool
	pairs map[[2]string]bool
	ids   map[string]bool
}

func TestCases(t *testing.T) {
	t.Parallel()

	known := knownCodes(t)
	have := coverage{
		codes: map[string]bool{}, rules: map[string]bool{},
		pairs: map[[2]string]bool{}, ids: map[string]bool{},
	}

	for _, row := range tsv(t, "cases.tsv", caseColumns) {
		checkRow(t, row, known, have)
	}

	checkCoverage(t, known, have)
}

func checkRow(tb testing.TB, row, known []string, have coverage) {
	tb.Helper()

	name, file, line, want := row[0], row[1], row[2], row[3]

	if have.ids[name] {
		tb.Errorf("%s: id twice", name)
	}

	have.ids[name] = true

	_, err := fs.Stat(vectors(), file)
	if err != nil {
		tb.Error(err)
	}

	if len(line) > maxFactsLine && want != errorText || strings.ContainsAny(line, "\n\r") {
		tb.Errorf("%s: a valid input line over MAX_FACTS_LINE or with a line break", name)
	}

	if want != errorText && !strings.Contains(line, licencesKey(tb)) {
		tb.Errorf("%s: the input line has not the hash of licences.txt", name)
	}

	checkWant(tb, name, want, known, have)
	checkRules(row[4], row[5], have)

	if (want == errorText) != (row[4] == none) {
		tb.Errorf("%s: only an error case has no deciding rule", name)
	}
}

func checkWant(tb testing.TB, name, want string, known []string, have coverage) {
	tb.Helper()

	switch {
	case want == errorText:
	case strings.HasPrefix(want, rejectText):
		code := strings.TrimPrefix(want, rejectText)
		if !slices.Contains(known, code) {
			tb.Errorf("%s: unknown code %s", name, code)
		}

		have.codes[code] = true
	case strings.HasPrefix(want, acceptText):
		checkAccept(tb, name, want, have)
	default:
		tb.Errorf("%s: output %q is none of accept, reject or error", name, want)
	}
}

func checkAccept(tb testing.TB, name, want string, have coverage) {
	tb.Helper()

	head, warn, hasWarn := strings.Cut(want, " warn ")
	if len(strings.Fields(head)) != 3 {
		tb.Errorf("%s: accept line %q", name, want)
	}

	if !hasWarn {
		return
	}

	labels := strings.Split(warn, ",")
	if !slices.IsSorted(labels) {
		tb.Errorf("%s: warnings not in bytewise order", name)
	}

	for _, label := range labels {
		if !slices.Contains(softLabels(), label) {
			tb.Errorf("%s: %s is no soft label", name, label)
		}

		have.codes["warn "+label] = true
	}
}

func checkRules(rule, later string, have coverage) {
	have.rules[rule] = true

	if later == none {
		return
	}

	for other := range strings.SplitSeq(later, ",") {
		have.pairs[[2]string{rule, other}] = true
	}
}

func checkCoverage(tb testing.TB, known []string, have coverage) {
	tb.Helper()

	for _, code := range known {
		if !have.codes[code] {
			tb.Errorf("no case that gives %s", code)
		}
	}

	for rule := 1; rule <= lastRule; rule++ {
		if !have.rules[strconv.Itoa(rule)] {
			tb.Errorf("no case decided by rule %d", rule)
		}
	}

	for rule := 1; rule < lastRule-1; rule++ {
		pair := [2]string{strconv.Itoa(rule), strconv.Itoa(rule + 1)}
		if !have.pairs[pair] {
			tb.Errorf("no case where rule %d decides and rule %d also applies", rule, rule+1)
		}
	}

	checkBoundaries(tb, have)
}

func checkBoundaries(tb testing.TB, have coverage) {
	tb.Helper()

	for _, label := range softLabels() {
		if !have.codes["warn "+label] {
			tb.Errorf("label %s is never a warning", label)
		}
	}

	for _, name := range []string{"accept-size-at-cap", "manifest-manifest-size", "error-line-over-cap"} {
		if !have.ids[name] {
			tb.Errorf("no boundary case %s", name)
		}
	}
}

func TestFrames(t *testing.T) {
	t.Parallel()

	known := knownCodes(t)
	seen := map[string]bool{}

	for _, row := range tsv(t, "frames.tsv", 4) {
		raw, err := hex.DecodeString(row[1])
		if err != nil || len(raw) > 2*maxManifest {
			t.Errorf("%s: input is not hex or is too long", row[0])
		}

		seen[frameKind(t, row, known)] = true
	}

	for _, kind := range []string{errorText, rejectText, acceptText} {
		if !seen[kind] {
			t.Errorf("frames.tsv has no %q frame", kind)
		}
	}
}

func frameKind(tb testing.TB, row, known []string) string {
	tb.Helper()

	want := row[2]

	switch {
	case want == errorText:
		return errorText
	case strings.HasPrefix(want, rejectText):
		if !slices.Contains(known, strings.TrimPrefix(want, rejectText)) {
			tb.Errorf("%s: unknown code in %q", row[0], want)
		}

		return rejectText
	case strings.HasPrefix(want, acceptText):
		return acceptText
	default:
		tb.Errorf("%s: output %q is none of accept, reject or error", row[0], want)

		return want
	}
}

func TestExchange(t *testing.T) {
	t.Parallel()

	stdin := []byte(readFile(t, "accept/stdin.bin"))
	stdout := readFile(t, "accept/stdout.txt")

	if !strings.HasSuffix(stdout, "\n") || strings.Count(stdout, "\n") != 1 {
		t.Error("stdout.txt is not one line")
	}

	facts, rest, found := bytes.Cut(stdin, []byte("\n"))
	if !found || len(facts) > maxFactsLine {
		t.Fatal("stdin.bin has no facts line within the cap")
	}

	count, body, found := bytes.Cut(rest, []byte("\n"))
	if !found || !lengthLine.Match(count) {
		t.Fatal("stdin.bin has no length line")
	}

	size, err := strconv.Atoi(string(count))
	if err != nil || size != len(body) {
		t.Errorf("stdin.bin: length line %s but %d bytes follow", count, len(body))
	}
}

func TestPolicy(t *testing.T) {
	t.Parallel()

	seen := map[string]bool{}

	for _, row := range tsv(t, "policy.tsv", 3) {
		if row[1] != "ok" && row[1] != errorText {
			t.Errorf("%q: want ok or error", row[0])
		}

		seen[row[1]] = true
	}

	if !seen["ok"] || !seen[errorText] {
		t.Error("policy.tsv needs lines that pass and lines that fail")
	}
}

func TestMerge(t *testing.T) {
	t.Parallel()

	pairs := map[[2]string]bool{}
	overlap := false

	for _, row := range tsv(t, "merge.tsv", 4) {
		first, second := strings.Fields(row[0]), strings.Fields(row[1])
		pairs[[2]string{first[2], second[2]}] = true
		overlap = overlap || sharesLabel(first[3], second[3])
	}

	for _, left := range []string{"any", "ci", "key", "none"} {
		for _, right := range []string{"any", "ci", "key", "none"} {
			if !pairs[[2]string{left, right}] {
				t.Errorf("merge.tsv has no pair of publisher kinds %s and %s", left, right)
			}
		}
	}

	if !overlap {
		t.Error("merge.tsv has no refuse lists that overlap")
	}
}

func sharesLabel(left, right string) bool {
	if left == none || right == none || left == right {
		return false
	}

	for label := range strings.SplitSeq(left, ",") {
		if slices.Contains(strings.Split(right, ","), label) {
			return true
		}
	}

	return false
}

func TestLocks(t *testing.T) {
	t.Parallel()

	listed := map[string]bool{}
	seen := map[string]bool{}

	for _, row := range tsv(t, "lock.tsv", 4) {
		listed[row[0]] = true
		seen[row[1]] = true

		_, err := fs.Stat(vectors(), "accept/lock/"+row[0])
		if err != nil {
			t.Error(err)
		}

		checkLockRow(t, row)
	}

	if !seen["ok"] || !seen["refuse"] {
		t.Error("lock.tsv needs locks that pass and locks that fail")
	}

	err := fs.WalkDir(
		vectors(),
		"accept/lock",
		func(path string, entry fs.DirEntry, err error) error {
			if err == nil && !entry.IsDir() && !listed[strings.TrimPrefix(path, "accept/lock/")] {
				t.Errorf("%s is not in lock.tsv", path)
			}

			return err
		},
	)
	if err != nil {
		t.Fatal(err)
	}
}

func checkLockRow(tb testing.TB, row []string) {
	tb.Helper()

	switch row[1] {
	case "ok":
		if row[2] != none || !strings.HasPrefix(row[0], "valid/") {
			tb.Errorf("%s: a valid lock has no fault line", row[0])
		}
	case "refuse":
		line, err := strconv.Atoi(row[2])
		if err != nil || line < 1 || !strings.HasPrefix(row[0], "refuse/") {
			tb.Errorf("%s: want a 1-based fault line", row[0])
		}
	default:
		tb.Errorf("%s: want ok or refuse", row[0])
	}
}

func licencesKey(tb testing.TB) string {
	tb.Helper()

	raw, err := fs.ReadFile(os.DirFS("../manifest/testdata"), "licences.txt")
	if err != nil {
		tb.Fatal(err)
	}

	sum := sha256.Sum256(raw)

	return `"licences":"sha256:` + hex.EncodeToString(sum[:]) + `"`
}

func TestResults(t *testing.T) {
	t.Parallel()

	seen := map[string]bool{}

	for _, row := range tsv(t, "results.tsv", 3) {
		if row[1] != "ok" && row[1] != errorText {
			t.Errorf("%q: want ok or error", row[0])
		}

		seen[row[1]] = true
	}

	if !seen["ok"] || !seen[errorText] {
		t.Error("results.tsv needs lines that pass and lines that fail")
	}
}

func TestExchangeLicences(t *testing.T) {
	t.Parallel()

	facts, _, _ := strings.Cut(readFile(t, "accept/stdin.bin"), "\n")
	if !strings.Contains(facts, licencesKey(t)) {
		t.Error("stdin.bin has not the hash of licences.txt")
	}
}

func firstColumn(tb testing.TB, name string) []string {
	tb.Helper()

	body, found := strings.CutSuffix(readFile(tb, name), "\n")
	if !found {
		tb.Fatalf("%s has no final newline", name)
	}

	names := []string{}

	for line := range strings.SplitSeq(body, "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			names = append(names, strings.Split(line, "\t")[0])
		}
	}

	return names
}

func TestDerivedCases(t *testing.T) {
	t.Parallel()

	for _, name := range firstColumn(t, "manifest/refuse.tsv") {
		_, err := fs.Stat(vectors(), "manifest/refuse/"+name+".json")
		if err != nil {
			t.Error(err)
		}
	}

	for _, name := range firstColumn(t, "canon/refuse.tsv") {
		if strings.HasPrefix(name, "repeat:") {
			if !repeatForm.MatchString(name) {
				t.Errorf("%s: want repeat:<two hex digits>:<count>", name)
			}

			continue
		}

		_, err := fs.Stat(vectors(), "canon/refuse/"+name+".json")
		if err != nil {
			t.Error(err)
		}
	}
}

var constantRow = regexp.MustCompile("(?m)^\\| `([A-Z_]+)` \\| (\\d+) \\|")

func constantsOf(tb testing.TB, raw string) map[string]string {
	tb.Helper()

	found := map[string]string{}

	for _, match := range constantRow.FindAllStringSubmatch(raw, -1) {
		found[match[1]] = match[2]
	}

	return found
}

func TestConstants(t *testing.T) {
	t.Parallel()

	raw, err := fs.ReadFile(os.DirFS("../spec"), "accept.md")
	if err != nil {
		t.Fatal(err)
	}

	_, rest, _ := strings.Cut(string(raw), "## Constants\n")
	body, _, _ := strings.Cut(rest, "\n## ")
	table := constantsOf(t, body)
	owned := map[string]string{}

	for _, row := range tsv(t, "constants.tsv", 2) {
		owned[row[0]] = row[1]

		if table[row[0]] != row[1] {
			t.Errorf("%s: the spec says %q, constants.tsv says %q", row[0], table[row[0]], row[1])
		}
	}

	manifestOwned := map[string]string{}

	for _, name := range firstColumn(t, "manifest/constants.tsv") {
		manifestOwned[name] = ""
	}

	for name := range table {
		_, mine := owned[name]
		_, theirs := manifestOwned[name]

		if !mine && !theirs {
			t.Errorf("%s is in the spec table and in no constants.tsv", name)
		}
	}
}
