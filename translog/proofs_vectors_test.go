package translog_test

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/translog"
	"github.com/rattlery/core/translog/note"
)

type dirTiles struct{ root string }

//nolint:funcorder // the helper sits beside its caller
func (d dirTiles) file(path string) ([]byte, error) {
	//nolint:wrapcheck // the caller adds the context
	return os.ReadFile(
		filepath.Join(d.root, filepath.FromSlash(path)),
	)
}

func (d dirTiles) Tile(level, index int64, width int) ([]byte, error) {
	return d.file(
		translog.Path(
			translog.PathTile,
			strconv.FormatInt(level, 10),
			strconv.FormatInt(index, 10),
			strconv.Itoa(width),
		),
	)
}

func (d dirTiles) Entries(index int64, width int) ([]byte, error) {
	return d.file(
		translog.Path(translog.PathEntries, strconv.FormatInt(index, 10), strconv.Itoa(width)),
	)
}

func mustHex(tb testing.TB, text string) [32]byte {
	tb.Helper()

	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != 32 {
		tb.Fatalf("hex %q", text)
	}

	return [32]byte(raw)
}

func treeCheckpoint(tb testing.TB) translog.Checkpoint {
	tb.Helper()

	lines := strings.Split(strings.TrimSpace(read(tb, "tree/root.txt")), "\n")
	root, err := base64.StdEncoding.DecodeString(lines[0])
	//nolint:errcheck // the value is a fixture or a fuzz probe
	size, _ := strconv.ParseInt(
		lines[1],
		10,
		64,
	)

	if err != nil {
		tb.Fatal(err)
	}

	return translog.Checkpoint{Size: size, Root: [32]byte(root), Cosign: nil}
}

func TestHashes(t *testing.T) {
	t.Parallel()

	rows := table(t, "hash.tsv").rows

	if got := translog.XEmptyRoot(); got != mustHex(t, rows[0][2]) {
		t.Error("empty root")
	}

	if got := translog.XLeafHash([]byte(rows[1][1])); got != mustHex(t, rows[1][2]) {
		t.Error("leaf hash")
	}

	entries := strings.Split(strings.TrimSuffix(read(t, "tree/entries.log"), "\n"), "\n")
	node := translog.XNodeHash(
		translog.XLeafHash([]byte(entries[0])),
		translog.XLeafHash([]byte(entries[1])),
	)

	if node != mustHex(t, rows[2][2]) {
		t.Error("node hash")
	}
}

func TestProveFromTiles(t *testing.T) {
	t.Parallel()

	tiles := dirTiles{root: "../testdata/log/tree"}
	check := treeCheckpoint(t)
	entries := strings.Split(strings.TrimSuffix(read(t, "tree/entries.log"), "\n"), "\n")

	for _, index := range []int64{0, 1, 7, 255, 256, 299} {
		err := translog.Prove(
			index,
			[]byte(entries[index]),
			check,
			tiles,
		)
		if err != nil {
			t.Errorf("index %d: %v", index, err)
		}
	}

	wantCode(t, "wrong entry", translog.Prove(5, []byte(entries[6]), check, tiles), "bad_proof")
	wantCode(t, "past size", translog.Prove(300, []byte(entries[0]), check, tiles), "bad_proof")
}

func TestConsistencyRows(t *testing.T) {
	t.Parallel()

	for _, row := range table(t, "tree/proofs.tsv").rows {
		if row[0] != "consistency" {
			continue
		}

		//nolint:errcheck // the value is a fixture or a fuzz probe
		oldSize, _ := strconv.ParseInt(
			row[1],
			10,
			64,
		)
		//nolint:errcheck // the value is a fixture or a fuzz probe
		size, _ := strconv.ParseInt(
			row[2],
			10,
			64,
		)

		var proof [][32]byte

		if row[4] != "" {
			for item := range strings.SplitSeq(row[4], ",") {
				proof = append(proof, mustHex(t, item))
			}
		}

		err := note.Consistent(oldSize, mustHex(t, row[3]), size, mustHex(t, row[5]), proof)
		if (err == nil) != (row[6] == "ok") {
			t.Errorf("%s old %d: %v, want %s", row[0], oldSize, err, row[6])
		}
	}
}

func TestExtendsOverTiles(t *testing.T) {
	t.Parallel()

	tiles := dirTiles{root: "../testdata/log/tree"}
	check := treeCheckpoint(t)

	for _, row := range table(t, "tree/proofs.tsv").rows {
		if row[0] != "consistency" || row[6] != "ok" {
			continue
		}

		//nolint:errcheck // the value is a fixture or a fuzz probe
		oldSize, _ := strconv.ParseInt(
			row[1],
			10,
			64,
		)
		saved := translog.Checkpoint{Size: oldSize, Root: mustHex(t, row[3]), Cosign: nil}

		err := translog.Extends(
			saved,
			check,
			tiles,
		)
		if err != nil {
			t.Errorf("old %d: %v", oldSize, err)
		}
	}

	saved := translog.Checkpoint{Size: 100, Root: [32]byte{1}, Cosign: nil}
	wantCode(t, "fork", translog.Extends(saved, check, tiles), "fork")
}

func TestReceipts(t *testing.T) {
	t.Parallel()

	hub := hubRanges(t)

	for _, row := range table(t, "receipt.tsv").rows {
		//nolint:errcheck // the value is a fixture or a fuzz probe
		now, _ := strconv.ParseInt(
			row[4],
			10,
			64,
		)

		_, _, _, err := translog.VerifyReceipt(
			[]byte(read(t, row[1])),
			hub,
			witnessSet(t, row[2], row[3]),
			now,
		)
		wantCode(t, row[0], err, row[5])
	}
}
