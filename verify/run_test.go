package verify_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/translog"
	"github.com/rattlery/core/verify"
)

const unavailable = "unavailable"

func code(err error) string {
	if err == nil {
		return "ok"
	}

	if fault, ok := errors.AsType[*verify.Error](err); ok {
		return fault.Code
	}

	if named, ok := errors.AsType[translog.Code](err); ok {
		return string(named)
	}

	switch {
	case errors.Is(err, verify.ErrUnavailable):
		return unavailable
	case errors.Is(err, verify.ErrNotFound):
		return "not_found"
	}

	return err.Error()
}

func number(tb testing.TB, text string) int64 {
	tb.Helper()

	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		tb.Fatal(err)
	}

	return value
}

func TestConstantsHoldTheSpecValues(t *testing.T) {
	t.Parallel()

	have := map[string]int64{
		"RELEASE_DELAY": verify.ReleaseDelay, "MAX_TREE_PACKAGES": verify.MaxTreePackages,
		"MAX_TREE_DEPTH": verify.MaxTreeDepth, "MAX_TREE_BYTES": verify.MaxTreeBytes,
		"MAX_TREE_ENTRIES": verify.MaxTreeEntries, "CACHE_CHANGING": verify.CacheChanging,
		"CACHE_MISS": verify.CacheMiss, "CACHE_BLOB": verify.CacheBlob,
		"MAX_CACHE_LINES": verify.MaxCacheLines, "MAX_SEARCH_SHARD": verify.MaxSearchShard,
		"MAX_CHECKSUMS": verify.MaxChecksums, "MAX_RELEASE_WALK": verify.MaxReleaseWalk,
	}

	for _, row := range table(t, "constants.tsv").rows {
		if have[row[0]] != number(t, row[1]) {
			t.Errorf("%s: %d, want %s", row[0], have[row[0]], row[1])
		}
	}
}

func TestChecksums(t *testing.T) {
	t.Parallel()

	unescape := strings.NewReplacer("\\n", "\n", "\\r", "\r", "\\t", "\t")

	for _, row := range table(t, "sums.tsv").records() {
		_, err := verify.ParseChecksums([]byte(unescape.Replace(row["text"])), row["source"] == "1")
		if got := code(err); got != row["want"] {
			t.Errorf("%s: %s, want %s", row["case"], got, row["want"])
		}
	}
}

func TestFreshness(t *testing.T) {
	t.Parallel()

	for _, row := range table(t, "fresh.tsv").records() {
		stale, err := verify.Freshness(
			number(t, row["now"]), number(t, row["cosigntime"]), number(t, row["expires"]),
			row["locked"] == "1", number(t, row["max_age"]),
		)

		got := code(err)
		if err == nil && stale {
			got = "stale"
		}

		if got != row["want"] {
			t.Errorf("%s: %s, want %s", row["case"], got, row["want"])
		}
	}
}

func TestRelease(t *testing.T) {
	t.Parallel()

	modes := map[string]verify.Mode{
		"install": verify.Install,
		"upgrade": verify.Upgrade,
		"urgent":  verify.Urgent,
	}

	for _, row := range table(t, "release.tsv").records() {
		err := verify.JudgeRelease(verify.Judgement{
			Product:  row["product"],
			Mode:     modes[row["mode"]],
			KeyHolds: row["key"] == "1",
			Bundle:   row["bundle"] == "1",
			Advisory: row["advisory"] == "1",
			Reused:   row["reused"] == "1",
			Highest:  row["highest"] == "1",
			Keys:     int(number(t, row["keys"])),
			Builders: int(number(t, row["builders"])),
			Age:      number(t, row["age"]),
		})
		if got := code(err); got != row["want"] {
			t.Errorf("%s: %s, want %s", row["case"], got, row["want"])
		}
	}
}

func TestInstallWalk(t *testing.T) {
	t.Parallel()

	for _, row := range table(t, "install.tsv").records() {
		releases := strings.Split(row["releases"], ",")
		if row["releases"] == "-" {
			releases = nil
		}

		err := verify.Walk(len(releases), func(position int) (bool, error) {
			switch item := releases[position]; item {
			case "unnamed", "missing":
				return false, nil
			case "ok":
				return true, nil
			default:
				return true, &verify.Error{Code: item, Detail: ""}
			}
		})
		if got := code(err); got != row["want"] {
			t.Errorf("%s: %s, want %s", row["case"], got, row["want"])
		}
	}
}

func TestServing(t *testing.T) {
	t.Parallel()

	dash := func(text string) string {
		if text == "-" {
			return ""
		}

		return text
	}

	for _, row := range table(t, "serve.tsv").records() {
		got := verify.Headers(row["path"], int(number(t, row["status"])))

		if got.CacheControl != row["cache_control"] ||
			got.ContentType != dash(row["content_type"]) ||
			got.Disposition != dash(row["disposition"]) {
			t.Errorf("%s: %+v", row["path"], got)
		}
	}
}

func TestCacheLines(t *testing.T) {
	t.Parallel()

	for _, row := range table(t, "cache.tsv").records() {
		use := verify.UseCacheLine(row["owner"], row["proved"] == "1", row["keymatch"] == "1")
		if got := map[bool]string{true: "use", false: "skip"}[use]; got != row["want"] {
			t.Errorf("%s: %s, want %s", row["case"], got, row["want"])
		}
	}

	for _, row := range table(t, "cachelist.tsv").records() {
		candidates := make([]int64, 0, 8)
		for text := range strings.SplitSeq(row["candidates"], ",") {
			candidates = append(candidates, number(t, text))
		}

		kept := verify.KeepCacheLines(candidates)

		texts := make([]string, 0, len(kept))
		for _, value := range kept {
			texts = append(texts, strconv.FormatInt(value, 10))
		}

		if got := strings.Join(texts, ","); got != row["want"] {
			t.Errorf("%s: %s", row["case"], got)
		}
	}
}

func TestTreeLimits(t *testing.T) {
	t.Parallel()

	for _, row := range table(t, "tree.tsv").records() {
		shape := verify.Shape{
			Packages: int(number(t, row["packages"])), Depth: int(number(t, row["depth"])),
			Bytes: number(t, row["bytes"]), Entries: number(t, row["entries"]),
			Mismatch: row["mismatch"] == "1", Edges: nil,
		}

		if row["edges"] != "-" {
			for edge := range strings.SplitSeq(row["edges"], ",") {
				from, to, _ := strings.Cut(edge, ">")
				shape.Edges = append(shape.Edges, [2]string{from, to})
			}
		}

		err := verify.WalkShape(shape, verify.Limits{Packages: 0, Depth: 0, Bytes: 0, Entries: 0})
		if got := code(err); got != row["want"] {
			t.Errorf("%s: %s, want %s", row["case"], got, row["want"])
		}
	}
}

func TestLimitsOnlyLower(t *testing.T) {
	t.Parallel()

	shape := verify.Shape{Packages: 3, Depth: 2, Bytes: 1, Entries: 1, Mismatch: false, Edges: nil}

	err := verify.WalkShape(shape, verify.Limits{Packages: 2, Depth: 0, Bytes: 0, Entries: 0})
	if code(err) != verify.CodeTreeLimit {
		t.Errorf("lowered limit: %v", err)
	}

	big := verify.Shape{Packages: 2049, Depth: 2, Bytes: 1, Entries: 1, Mismatch: false, Edges: nil}

	err = verify.WalkShape(big, verify.Limits{Packages: 1 << 20, Depth: 0, Bytes: 0, Entries: 0})
	if code(err) != verify.CodeTreeLimit {
		t.Errorf("raised limit: %v", err)
	}
}

type fake struct {
	replies map[string]verify.Reply
}

func (f fake) Get(file string) verify.Reply {
	if reply, ok := f.replies[file]; ok {
		return reply
	}

	return verify.Reply{Status: 404, Body: nil}
}

func sumName(data []byte) string {
	sum := sha256.Sum256(data)

	return hex.EncodeToString(sum[:])
}

func TestMirrorAnswers(t *testing.T) {
	t.Parallel()

	body := []byte("the file")
	file := "blob/sha256/" + sumName(body)

	reply := map[string]verify.Reply{
		"ok":   {Status: 200, Body: body},
		"404":  {Status: 404, Body: nil},
		"429":  {Status: 429, Body: nil},
		"503":  {Status: 503, Body: nil},
		"hash": {Status: 200, Body: []byte("other")},
	}

	for _, row := range table(t, "source.tsv").records() {
		mirrors := verify.Mirrors{
			fake{map[string]verify.Reply{file: reply[row["first"]]}},
			fake{map[string]verify.Reply{file: reply[row["second"]]}},
		}

		data, err := mirrors.File(file)

		var got string

		switch {
		case errors.Is(err, verify.ErrNotFound):
			got = "tombstone"
		case errors.Is(err, verify.ErrUnavailable):
			got = unavailable
		case err == nil && !bytes.Equal(data, body):
			got = "wrong bytes"
		default:
			got = "ok"
		}

		if got != row["want"] {
			t.Errorf("%s: %s, want %s", row["case"], got, row["want"])
		}
	}
}

func TestMirrorRetriesTheFirstSource(t *testing.T) {
	t.Parallel()

	calls := 0
	first := countdown{fails: 1, calls: &calls}

	_, err := verify.Mirrors{first}.File("log/checkpoint")
	if err != nil || calls != 2 {
		t.Errorf("calls %d, error %v", calls, err)
	}
}

type countdown struct {
	calls *int
	fails int
}

func (c countdown) Get(string) verify.Reply {
	*c.calls++
	if *c.calls <= c.fails {
		return verify.Reply{Status: 429, Body: nil}
	}

	return verify.Reply{Status: 200, Body: []byte("x")}
}

func TestDisplayFormat(t *testing.T) {
	t.Parallel()

	err := verify.Display("package/acme/x.json", []byte(`{"format":1}`))
	if err != nil {
		t.Error(err)
	}

	for _, text := range []string{`{"format":2}`, `{"name":"x"}`, `{"format":"1"}`, "nope"} {
		if got := code(verify.Display("package/acme/x.json", []byte(text))); got != "bad_format" {
			t.Errorf("%s: %s", text, got)
		}
	}
}

func TestTombstoneQuestion(t *testing.T) {
	t.Parallel()

	name := sumName([]byte("blob"))
	stonePath := translog.Path(translog.PathTombstone, name)

	raw, err := os.ReadFile(filepath.Join("..", "testdata", "log", "entry", "withdraw.json"))
	if err != nil {
		t.Fatal(err)
	}

	entry, err := translog.ParseEntry(raw)
	if err != nil {
		t.Fatal(err)
	}

	stone := func(hash string) []byte {
		return []byte(`{"entry":"` + hash + `","format":1,"reason":"withdrawn"}`)
	}

	cases := map[string]struct {
		want string
		body []byte
	}{
		"none":     {unavailable, nil},
		"garbage":  {unavailable, []byte("garbage")},
		"backed":   {"gone", stone(entry.Hash())},
		"unbacked": {"bad_tombstone", stone("sha256:" + strings.Repeat("0", 64))},
	}

	for label, item := range cases {
		replies := map[string]verify.Reply{}
		if item.body != nil {
			replies[stonePath] = verify.Reply{Status: 200, Body: item.body}
		}

		err := verify.Tombstone(verify.Mirrors{fake{replies}}, name, []translog.Entry{entry})
		if got := code(err); got != item.want {
			t.Errorf("%s: %s, want %s", label, got, item.want)
		}
	}
}
