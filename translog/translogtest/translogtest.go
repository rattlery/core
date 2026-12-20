// Package translogtest holds the golden-file loader and the fakes that other packages build against.
package translogtest

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/rattlery/core/translog"
)

const (
	sourceHead = "# source: "
	columnHead = "# columns: "
	headLines  = 2
	tileWidth  = 256
	tileBits   = 8
)

var (
	ErrNoTable   = errors.New("translogtest: not a table")
	ErrMissing   = errors.New("translogtest: not found")
	ErrRowLength = errors.New("translogtest: row has the wrong number of cells")
)

type Vectors struct{ FS fs.FS }

type Table struct {
	Columns []string
	Rows    [][]string
}

func (v Vectors) Read(name string) ([]byte, error) {
	data, err := fs.ReadFile(v.FS, name)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrMissing, name)
	}

	return data, nil
}

func (v Vectors) Table(name string) (Table, error) {
	raw, err := v.Read(name)
	if err != nil {
		return Table{}, err
	}

	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) < headLines || !strings.HasPrefix(lines[0], sourceHead) ||
		!strings.HasPrefix(lines[1], columnHead) {
		return Table{}, fmt.Errorf("%w: %s", ErrNoTable, name)
	}

	columns := strings.Split(strings.TrimPrefix(lines[1], columnHead), ", ")
	rows := make([][]string, 0, len(lines)-headLines)

	for _, line := range lines[headLines:] {
		cells := strings.Split(line, "\t")
		if len(cells) != len(columns) {
			return Table{}, fmt.Errorf("%w: %s: %q", ErrRowLength, name, line)
		}

		rows = append(rows, cells)
	}

	return Table{Columns: columns, Rows: rows}, nil
}

type MapFetcher struct {
	Tiles   map[[3]int64][]byte
	Bundles map[[2]int64][]byte
	Files   map[string][]byte
}

var _ translog.Fetcher = MapFetcher{Tiles: nil, Bundles: nil, Files: nil}

func (m MapFetcher) Tile(level, index int64, width int) ([]byte, error) {
	data, ok := m.Tiles[[3]int64{level, index, int64(width)}]
	if !ok {
		return nil, fmt.Errorf("%w: tile %d/%d/%d", ErrMissing, level, index, width)
	}

	return data, nil
}

func (m MapFetcher) Entries(index int64, width int) ([]byte, error) {
	data, ok := m.Bundles[[2]int64{index, int64(width)}]
	if !ok {
		return nil, fmt.Errorf("%w: bundle %d/%d", ErrMissing, index, width)
	}

	return data, nil
}

func (m MapFetcher) File(path string) ([]byte, error) {
	data, ok := m.Files[path]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrMissing, path)
	}

	return data, nil
}

//nolint:govet // the field order is the contract
type LogFetcher struct {
	Log   [][]byte
	Files map[string][]byte
	cache map[[2]int64][32]byte
}

var _ translog.Fetcher = (*LogFetcher)(nil)

func NewLogFetcher(log [][]byte, files map[string][]byte) *LogFetcher {
	return &LogFetcher{Log: log, Files: files, cache: map[[2]int64][32]byte{}}
}

//nolint:funcorder // the helper sits beside its caller
func (l *LogFetcher) subtree(height, index int64) [32]byte {
	key := [2]int64{height, index}
	if got, ok := l.cache[key]; ok {
		return got
	}

	var out [32]byte

	if height == 0 {
		out = leaf(l.Log[index])
	} else {
		out = node(
			//nolint:mnd // the width is a fixed part of the format
			l.subtree(height-1, index*2),
			l.subtree(height-1, index*2+1),
		)
	}

	l.cache[key] = out

	return out
}

func (l *LogFetcher) Tile(level, index int64, width int) ([]byte, error) {
	out := make([]byte, 0, width*sha256.Size)

	for slot := range int64(width) {
		position := index*tileWidth + slot
		if (position+1)<<(tileBits*level) > int64(len(l.Log)) {
			return nil, fmt.Errorf("%w: tile %d/%d/%d", ErrMissing, level, index, width)
		}

		hash := l.subtree(tileBits*level, position)
		out = append(out, hash[:]...)
	}

	return out, nil
}

func (l *LogFetcher) Entries(index int64, width int) ([]byte, error) {
	var out []byte

	for slot := range int64(width) {
		position := index*tileWidth + slot
		if position >= int64(len(l.Log)) {
			return nil, fmt.Errorf("%w: bundle %d/%d", ErrMissing, index, width)
		}

		out = binary.BigEndian.AppendUint16(
			out,
			//nolint:gosec // canon bounds every number to 2^53
			uint16(len(l.Log[position])),
		)
		out = append(out, l.Log[position]...)
	}

	return out, nil
}

func (l *LogFetcher) File(path string) ([]byte, error) {
	data, ok := l.Files[path]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrMissing, path)
	}

	return data, nil
}

func leaf(entry []byte) [32]byte {
	return sha256.Sum256(append([]byte{0}, entry...))
}

func node(left, right [32]byte) [32]byte {
	return sha256.Sum256(append(append([]byte{1}, left[:]...), right[:]...))
}
