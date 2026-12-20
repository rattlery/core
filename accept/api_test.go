package accept_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/accept"
	"github.com/rattlery/core/manifest"
)

const (
	defaultPolicy = "policy signed any -"
	notCanonical  = "reject NOT_CANONICAL"
	sizeRefused   = "reject MANIFEST_SIZE"
	acceptKey     = "accept signed key"
)

func escapes() *strings.Replacer {
	return strings.NewReplacer(`\n`, "\n", `\r`, "\r", `\t`, "\t")
}

func frame(line string, data []byte) []byte {
	sent := data[:min(len(data), maxManifest+1)]

	return []byte(line + "\n" + strconv.Itoa(len(sent)) + "\n" + string(sent))
}

func through(tb testing.TB, input []byte) string {
	tb.Helper()

	data, facts, policy, err := accept.DecodeInput(input)
	if err != nil {
		return errorText
	}

	again, err := accept.EncodeInput(data, facts, policy)
	if err != nil || !bytes.Equal(again, input) {
		tb.Errorf("EncodeInput gives %q, %v for %q", again, err, input)
	}

	result, err := accept.Check(data, facts, policy)
	if err != nil {
		return errorText
	}

	return result.String()
}

func TestGoldenCases(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "cases.tsv", caseColumns) {
		got := through(t, frame(row[2], []byte(readFile(t, row[1]))))
		if got != row[3] {
			t.Errorf("%s: got %q, want %q", row[0], got, row[3])
		}
	}
}

func TestGoldenFrames(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "frames.tsv", 4) {
		raw, err := hex.DecodeString(row[1])
		if err != nil {
			t.Fatal(err)
		}

		if got := through(t, raw); got != row[2] {
			t.Errorf("%s: got %q, want %q", row[0], got, row[2])
		}
	}
}

func TestGoldenExchange(t *testing.T) {
	t.Parallel()

	got := through(t, []byte(readFile(t, "accept/stdin.bin")))
	if got+"\n" != readFile(t, "accept/stdout.txt") {
		t.Errorf("got %q", got)
	}
}

func TestGoldenResults(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "results.tsv", 3) {
		line := escapes().Replace(row[0])
		result, err := accept.ParseResult(line)

		if (err == nil) != (row[1] == "ok") {
			t.Errorf("%q: error %v, want %s", line, err, row[1])
		}

		if err == nil && result.String() != line {
			t.Errorf("%q: String gives %q", line, result.String())
		}
	}
}

func TestGoldenPolicy(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "policy.tsv", 3) {
		line := escapes().Replace(row[0])
		policy, err := accept.ParsePolicy(line)

		if (err == nil) != (row[1] == "ok") {
			t.Errorf("%q: error %v, want %s", line, err, row[1])
		}

		if err == nil && policy.String() != line {
			t.Errorf("%q: String gives %q", line, policy.String())
		}
	}
}

func TestGoldenMerge(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "merge.tsv", 4) {
		left, err := accept.ParsePolicy(row[0])
		right, other := accept.ParsePolicy(row[1])

		if err != nil || other != nil {
			t.Fatalf("%q: %v %v", row[0], err, other)
		}

		for _, got := range []accept.Policy{left.Merge(right), right.Merge(left)} {
			again, err := accept.ParsePolicy(got.String())
			if got.String() != row[2] || err != nil || again.String() != row[2] {
				t.Errorf("%q and %q: got %q, want %q", row[0], row[1], got.String(), row[2])
			}
		}
	}
}

func TestGoldenLocks(t *testing.T) {
	t.Parallel()

	for _, row := range tsv(t, "lock.tsv", 4) {
		raw := []byte(readFile(t, "accept/lock/"+row[0]))
		lock, err := accept.ParseLock(raw)

		if row[1] == "ok" {
			if err != nil || !bytes.Equal(lock.Encode(), raw) {
				t.Errorf("%s: error %v or Encode differs", row[0], err)
			}

			continue
		}

		var fault *accept.LockError

		if !errors.As(err, &fault) || strconv.Itoa(fault.Line) != row[2] {
			t.Errorf("%s: got %v, want line %s", row[0], err, row[2])
		}
	}
}

func TestLockErrorText(t *testing.T) {
	t.Parallel()

	_, err := accept.ParseLock(nil)
	if err == nil || !strings.HasPrefix(err.Error(), "accept: lock line 1: ") {
		t.Errorf("got %v", err)
	}
}

func listing(tb testing.TB, dir string) []string {
	tb.Helper()

	entries, err := fs.ReadDir(vectors(), dir)
	if err != nil {
		tb.Fatal(err)
	}

	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, strings.TrimSuffix(entry.Name(), ".json"))
	}

	return names
}

func verdict(tb testing.TB, data []byte) string {
	tb.Helper()

	line := `{"evidence":"key","format":1,"labels":[],"licences":"` + licencesHash(tb) +
		`","lowest":"signed","publisher":"any","rechecked":false,"refuse":[]}`

	return through(tb, frame(line, data))
}

func licencesHash(tb testing.TB) string {
	tb.Helper()

	_, rest, _ := strings.Cut(licencesKey(tb), `:"`)

	return strings.TrimSuffix(rest, `"`)
}

func TestDerivedManifests(t *testing.T) {
	t.Parallel()

	codes := map[string]string{}

	for _, row := range tsv2(t, "manifest/refuse.tsv") {
		codes[row[0]] = row[1]
	}

	for _, name := range listing(t, "manifest/refuse") {
		got := verdict(t, []byte(readFile(t, "manifest/refuse/"+name+".json")))
		if got != rejectText+codes[name] || codes[name] == "" {
			t.Errorf("manifest/refuse/%s: got %q, want %q", name, got, codes[name])
		}
	}

	for _, name := range listing(t, "manifest/valid") {
		got := verdict(t, []byte(readFile(t, "manifest/valid/"+name+".json")))
		if got != acceptKey {
			t.Errorf("manifest/valid/%s: got %q", name, got)
		}
	}
}

func tsv2(tb testing.TB, name string) [][]string {
	tb.Helper()

	rows := [][]string{}

	for line := range strings.SplitSeq(strings.TrimSuffix(readFile(tb, name), "\n"), "\n") {
		if !strings.HasPrefix(line, "#") {
			rows = append(rows, strings.Split(line, "\t"))
		}
	}

	return rows
}

func TestDerivedCanon(t *testing.T) {
	t.Parallel()

	for _, name := range listing(t, "canon/refuse") {
		data := []byte(readFile(t, "canon/refuse/"+name+".json"))
		want := notCanonical

		if len(data) > maxManifest {
			want = sizeRefused
		}

		if got := verdict(t, data); got != want {
			t.Errorf("canon/refuse/%s: got %q, want %q", name, got, want)
		}
	}

	for _, row := range tsv2(t, "canon/refuse.tsv") {
		if strings.HasPrefix(row[0], "repeat:") {
			checkRepeat(t, row[0])
		}
	}
}

func checkRepeat(tb testing.TB, entry string) {
	tb.Helper()

	parts := strings.Split(entry, ":")

	size, err := strconv.Atoi(parts[2])
	if err != nil {
		tb.Fatal(err)
	}

	want := notCanonical
	if size > maxManifest {
		want = sizeRefused
	}

	got := verdict(tb, bytes.Repeat([]byte{mustByte(tb, parts[1])}, size))
	if got != want {
		tb.Errorf("%s: got %q, want %q", entry, got, want)
	}
}

func TestDerivedCanonValid(t *testing.T) {
	t.Parallel()

	for _, name := range listing(t, "canon/valid") {
		data := []byte(readFile(t, "canon/valid/"+name+".json"))
		got := verdict(t, data)
		inCap := len(data) <= maxManifest
		refused := got == sizeRefused || got == notCanonical || got == errorText

		if inCap == (got == sizeRefused) || inCap && refused {
			t.Errorf("canon/valid/%s: got %q", name, got)
		}
	}
}

func mustByte(tb testing.TB, text string) byte {
	tb.Helper()

	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != 1 {
		tb.Fatalf("bad byte %q", text)
	}

	return raw[0]
}

func TestOrder(t *testing.T) {
	t.Parallel()

	facts := accept.Facts{
		Evidence: accept.EvidenceNone, Rechecked: false,
		Labels: []string{accept.LabelHeld, accept.LabelRevoked},
	}

	policy, err := accept.ParsePolicy(defaultPolicy)
	if err != nil {
		t.Fatal(err)
	}

	got, err := accept.Check([]byte("{"), facts, policy)
	if err != nil || got.Code != manifest.CodeNotCanonical {
		t.Errorf("rule 1 first: %v %v", got, err)
	}

	got, err = accept.Check([]byte(readFile(t, "manifest/valid/minimal.json")), facts, policy)
	if err != nil || got.Code != accept.Revoked || got.Accepted {
		t.Errorf("revoked before held: %v %v", got, err)
	}
}

func TestInvalidFacts(t *testing.T) {
	t.Parallel()

	policy, err := accept.ParsePolicy(defaultPolicy)
	if err != nil {
		t.Fatal(err)
	}

	for _, facts := range []accept.Facts{
		{Evidence: "other", Rechecked: false, Labels: nil},
		{Evidence: accept.EvidenceKey, Rechecked: false, Labels: []string{accept.LabelYanked, accept.LabelStale}},
		{Evidence: accept.EvidenceKey, Rechecked: false, Labels: []string{accept.LabelStale, accept.LabelStale}},
		{Evidence: accept.EvidenceKey, Rechecked: false, Labels: []string{"withdrawing"}},
	} {
		got, err := accept.Check([]byte("{"), facts, policy)
		if err == nil || got.String() != "reject " {
			t.Errorf("%v: got %v, %v", facts, got, err)
		}
	}
}

func validFacts() (accept.Facts, accept.Policy) {
	policy, err := accept.ParsePolicy(defaultPolicy)
	if err != nil {
		panic(err)
	}

	return accept.Facts{Evidence: accept.EvidenceKey, Rechecked: false, Labels: nil}, policy
}

func TestDecodeFraming(t *testing.T) {
	t.Parallel()

	facts, policy := validFacts()

	good, err := accept.EncodeInput(nil, facts, policy)
	if err != nil {
		t.Fatal(err)
	}

	head, _, _ := bytes.Cut(good, []byte("\n"))

	for name, input := range map[string][]byte{
		"zero length, no line feed": append(slices.Clone(head), "\n0"...),
		"no length line":            append(slices.Clone(head), '\n'),
		"facts only":                head,
	} {
		_, _, _, decodeErr := accept.DecodeInput(input)
		if decodeErr == nil {
			t.Errorf("%s: taken", name)
		}
	}

	data, _, _, err := accept.DecodeInput(good)
	if err != nil || len(data) != 0 {
		t.Errorf("empty manifest: %q, %v", data, err)
	}
}

func TestDecodeCopies(t *testing.T) {
	t.Parallel()

	facts, policy := validFacts()

	input, err := accept.EncodeInput([]byte("abc"), facts, policy)
	if err != nil {
		t.Fatal(err)
	}

	data, _, _, err := accept.DecodeInput(input)
	if err != nil {
		t.Fatal(err)
	}

	clear(input)

	if string(data) != "abc" {
		t.Errorf("body aliases the input: %q", data)
	}
}

func TestEncodeRefusesInvalid(t *testing.T) {
	t.Parallel()

	facts, policy := validFacts()
	badFacts := accept.Facts{Evidence: "other", Rechecked: false, Labels: nil}
	badPolicy := accept.Policy{Lowest: "x", Publisher: accept.KindAny, Refuse: nil}

	out, err := accept.EncodeInput(nil, badFacts, policy)
	if err == nil || out != nil {
		t.Error("invalid facts taken")
	}

	out, err = accept.EncodeInput(nil, facts, badPolicy)
	if err == nil || out != nil {
		t.Error("invalid policy taken")
	}
}

func TestEncodeCutsAtCount(t *testing.T) {
	t.Parallel()

	facts, policy := validFacts()

	out, err := accept.EncodeInput(bytes.Repeat([]byte("a"), maxManifest+5000), facts, policy)
	if err != nil {
		t.Fatal(err)
	}

	_, rest, _ := bytes.Cut(out, []byte("\n"))
	count, body, _ := bytes.Cut(rest, []byte("\n"))

	if string(count) != strconv.Itoa(maxManifest+1) || len(body) != maxManifest+1 {
		t.Errorf("count %s, body %d", count, len(body))
	}
}

func TestWarningsNilWhenNone(t *testing.T) {
	t.Parallel()

	facts, policy := validFacts()

	got, err := accept.Check([]byte(readFile(t, "manifest/valid/minimal.json")), facts, policy)
	if err != nil || !got.Accepted || got.Warnings != nil {
		t.Errorf("got %#v, %v", got, err)
	}
}

func TestEveryCodeParses(t *testing.T) {
	t.Parallel()

	for _, code := range knownCodes(t) {
		line := rejectText + code

		got, err := accept.ParseResult(line)
		if err != nil || got.Accepted || string(got.Code) != code || got.String() != line {
			t.Errorf("%s: got %#v, %v", code, got, err)
		}
	}
}
