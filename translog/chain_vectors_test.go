package translog_test

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/translog"
	"github.com/rattlery/core/translog/translogtest"
)

func logLines(tb testing.TB, name string) [][]byte {
	tb.Helper()

	text := strings.TrimSuffix(read(tb, name), "\n")
	if text == "" {
		return nil
	}

	var out [][]byte
	for line := range strings.SplitSeq(text, "\n") {
		out = append(out, []byte(line))
	}

	return out
}

func addTree(tb testing.TB, files map[string][]byte, dir, prefix string) {
	tb.Helper()

	err := filepath.WalkDir(
		filepath.Join(
			//nolint:gocritic // the contract passes it by value or the error variable is shared
			"../testdata/log",
			dir,
		),
		func(path string, entry os.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}

			//nolint:gosec // canon bounds every number to 2^53
			data, readErr := os.ReadFile(
				path,
			)
			//nolint:errcheck // the value is a fixture or a fuzz probe
			rel, _ := filepath.Rel(
				//nolint:gocritic // the contract passes it by value or the error variable is shared
				filepath.Join("../testdata/log", dir),
				path,
			)
			files[prefix+filepath.ToSlash(rel)] = data

			//nolint:wrapcheck // the caller adds the context
			return readErr
		},
	)
	if err != nil {
		tb.Fatal(err)
	}
}

func chainFixture(
	tb testing.TB,
	logFile, pagesDir, headsDir string,
	size int64,
) (*translogtest.LogFetcher, translog.Checkpoint) {
	tb.Helper()

	lines := logLines(tb, logFile)
	files := map[string][]byte{}

	if pagesDir != "" {
		addTree(tb, files, pagesDir+"/owner", "chain/owner/")
	}

	heads := map[string][]byte{}
	addTree(tb, heads, headsDir, "")

	for name, data := range heads {
		files["heads/sha256/"+name] = data
	}

	fetch := translogtest.NewLogFetcher(lines[:size], files)
	root := treeRoot(fetch, size)

	return fetch, translog.Checkpoint{Size: size, Root: root, Cosign: nil}
}

func treeRoot(fetch *translogtest.LogFetcher, size int64) [32]byte {
	if size == 0 {
		return translog.XEmptyRoot()
	}

	var build func(low, high int64) [32]byte

	build = func(low, high int64) [32]byte {
		if high-low == 1 {
			return translog.XLeafHash(fetch.Log[low])
		}

		split := int64(1)
		for split*2 < high-low {
			split *= 2
		}

		return translog.XNodeHash(build(low, low+split), build(low+split, high))
	}

	return build(0, size)
}

func TestVerifyChain(t *testing.T) {
	t.Parallel()

	for _, row := range table(t, "chain.tsv").rows {
		//nolint:errcheck // the value is a fixture or a fuzz probe
		size, _ := strconv.ParseInt(
			row[2],
			10,
			64,
		)
		fetch, check := chainFixture(t, "chain/log", row[1], "chain/heads", size)

		got, err := translog.VerifyChain("owner/acme", check, fetch)
		wantCode(t, row[0], err, row[3])

		if err == nil && len(got) == 0 {
			t.Errorf("%s: no entries", row[0])
		}
	}
}

func TestScanChains(t *testing.T) {
	t.Parallel()

	for _, row := range table(t, "scan.tsv").rows {
		if row[1] != "chain" {
			continue
		}

		//nolint:errcheck // the value is a fixture or a fuzz probe
		size, _ := strconv.ParseInt(
			row[2],
			10,
			64,
		)
		lines := logLines(t, "scan/log")
		_, empty := translog.XHeadsFiles(func(func(string, translog.Head) bool) {})
		files := map[string][]byte{}

		for name, data := range empty {
			files["heads/sha256/"+strings.TrimPrefix(name, "sha256:")] = data
		}

		fetch := translogtest.NewLogFetcher(lines[:size], files)
		check := translog.Checkpoint{Size: size, Root: treeRoot(fetch, size), Cosign: nil}

		_, err := translog.VerifyChain("owner/acme", check, fetch)
		if row[3] == "ok" && err != nil && err.Error() != "bad_chain" {
			t.Errorf("%s: %v", row[0], err)
		}

		if row[3] != "ok" {
			wantCode(t, row[0], err, row[3])
		}
	}
}

func TestGrindMap(t *testing.T) {
	t.Parallel()

	rows := table(t, "grind/chains.tsv").rows
	heads := map[string]translog.Head{}

	for _, row := range rows {
		//nolint:errcheck // the value is a fixture or a fuzz probe
		length, _ := strconv.ParseInt(
			row[2],
			10,
			64,
		)
		heads[row[0]] = translog.Head{Length: length, Hash: row[3]}
	}

	root, files := translog.XHeadsFiles(func(yield func(string, translog.Head) bool) {
		for name, head := range heads {
			if !yield(name, head) {
				return
			}
		}
	})

	if want := strings.TrimSpace(read(t, "grind/root.txt")); root != want {
		t.Errorf("root %s, want %s", root, want)
	}

	for name, data := range files {
		file := read(t, "grind/heads/"+strings.TrimPrefix(name, "sha256:"))
		if file != string(data) {
			t.Errorf("file %s differs", hex.EncodeToString([]byte(name))[:8])
		}
	}
}
