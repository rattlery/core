package translog

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/rattlery/core/canon"
	"golang.org/x/mod/sumdb/tlog"
)

const (
	tileHeight   = 8
	receiptHead  = "c2sp.org/tlog-proof@v1"
	extraPrefix  = "extra "
	indexPrefix  = "index "
	receiptFixed = 3
	hashLength   = 32
)

func badProof() error { return CodeBadProof }

type tileAdapter struct {
	reader TileReader
	fail   error
}

func (*tileAdapter) Height() int { return tileHeight }

func (a *tileAdapter) ReadTiles(tiles []tlog.Tile) ([][]byte, error) {
	out := make([][]byte, len(tiles))

	for index, tile := range tiles {
		data, err := a.reader.Tile(int64(tile.L), tile.N, tile.W)
		if err != nil {
			a.fail = err

			return nil, fmt.Errorf("translog: tile: %w", err)
		}

		out[index] = data
	}

	return out, nil
}

func (*tileAdapter) SaveTiles([]tlog.Tile, [][]byte) {}

func hashReader(tiles TileReader, size int64, root [32]byte) (tlog.HashReaderFunc, *tileAdapter) {
	adapter := &tileAdapter{reader: tiles, fail: nil}
	reader := tlog.TileHashReader(tlog.Tree{N: size, Hash: tlog.Hash(root)}, adapter)

	return reader.ReadHashes, adapter
}

func (a *tileAdapter) fault(err error) error {
	if a.fail != nil {
		return a.fail
	}

	if err == nil {
		return nil
	}

	return badProof()
}

func Extends(saved, next Checkpoint, tiles TileReader) error {
	switch {
	case next.Size < saved.Size:
		return CodeRollback
	case saved.Size == next.Size:
		if saved.Root != next.Root {
			return CodeFork
		}

		return nil
	case saved.Size == 0:
		if saved.Root != emptyRoot() {
			return CodeFork
		}

		return nil
	}

	read, adapter := hashReader(tiles, next.Size, next.Root)

	got, err := tlog.TreeHash(saved.Size, read)
	if err != nil {
		return adapter.fault(err)
	}

	if [32]byte(got) != saved.Root {
		return CodeFork
	}

	return nil
}

func Prove(
	index int64,
	entry []byte,
	//nolint:varnamelen // short name in a short scope
	c Checkpoint,
	tiles TileReader,
) error {
	if index < 0 || index >= c.Size {
		return badProof()
	}

	read, adapter := hashReader(tiles, c.Size, c.Root)

	proof, err := tlog.ProveRecord(c.Size, index, read)
	if err != nil {
		return adapter.fault(err)
	}

	return checkInclusion(index, c, entry, proof)
}

func checkInclusion(index int64, c Checkpoint, entry []byte, proof []tlog.Hash) error {
	if index < 0 || index >= c.Size || len(proof) > maxProof ||
		tlog.CheckRecord(
			proof,
			c.Size,
			tlog.Hash(c.Root),
			index,
			tlog.Hash(leafHash(entry)),
		) != nil {
		return badProof()
	}

	return nil
}

type receipt struct {
	entry []byte
	proof []tlog.Hash
	note  []byte
	index int64
}

//nolint:cyclop // one flat check for each field of the format
func parseReceipt(data []byte) (receipt, error) {
	var none receipt

	lines := strings.Split(string(data), "\n")
	if len(data) > maxReceipt || len(lines) < receiptFixed+2 || lines[0] != receiptHead {
		return none, badProof()
	}

	extra, hasExtra := strings.CutPrefix(lines[1], extraPrefix)
	indexText, hasIndex := strings.CutPrefix(lines[2], indexPrefix)

	index, okIndex := decimalZero(indexText)
	if !hasExtra || !hasIndex || !okIndex {
		return none, badProof()
	}

	out := receipt{entry: nil, proof: nil, note: nil, index: index}
	position := receiptFixed

	for ; position < len(lines) && lines[position] != ""; position++ {
		raw, err := canon.DecodeBase64(lines[position])
		if err != nil || len(raw) != hashLength || len(out.proof) >= maxProof {
			return none, badProof()
		}

		out.proof = append(out.proof, tlog.Hash(raw))
	}

	if position >= len(lines)-1 {
		return none, badProof()
	}

	out.note = []byte(strings.Join(lines[position+1:], "\n"))

	entry, err := canon.DecodeBase64(extra)
	if err != nil {
		return none, badProof()
	}

	if len(entry) > maxEntry {
		return none, badEntry()
	}

	out.entry = entry

	return out, nil
}

//nolint:revive // the contract gives four results
func VerifyReceipt(
	data []byte,
	hub []KeyRange,
	//nolint:varnamelen // short name in a short scope
	w Witnesses,
	now int64,
) (Entry, int64, Checkpoint, error) {
	var none Checkpoint

	parsed, err := parseReceipt(data)
	if err != nil {
		return Entry{}, 0, none, err
	}

	entry, err := ParseEntry(parsed.entry)
	if err != nil || !bytes.Equal(entry.Encode(), parsed.entry) {
		return Entry{}, 0, none, badEntry()
	}

	checkpoint, err := VerifyCheckpoint(parsed.note, hub, w, now)
	if err != nil {
		return Entry{}, 0, none, err
	}

	err = checkInclusion(
		parsed.index,
		checkpoint,
		parsed.entry,
		parsed.proof,
	)
	if err != nil {
		return Entry{}, 0, none, err
	}

	return entry, parsed.index, checkpoint, nil
}
