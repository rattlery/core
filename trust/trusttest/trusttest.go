// Package trusttest holds the golden-file loader and the fakes that other packages build against.
//
//nolint:exhaustruct_v5,govet // the rows fill the fields in turn, and the field order is not the contract
package trusttest

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"strconv"
	"strings"

	"github.com/rattlery/core/translog/translogtest"
	"github.com/rattlery/core/trust"
)

var (
	ErrUnreachable = errors.New("trusttest: source unreachable")
	ErrOverride    = errors.New("trusttest: bad override")
)

const (
	base       = "update/base"
	removed    = "-"
	unreached  = "!"
	secondMark = "@"
)

type Source struct {
	Files map[string][]byte
	Down  map[string]bool
}

var _ trust.Fetcher = (*Source)(nil)

func (s *Source) File(path string, limit int64) ([]byte, error) {
	if s.Down[path] {
		return nil, ErrUnreachable
	}

	data, ok := s.Files[path]

	switch {
	case !ok:
		return nil, trust.ErrNotFound
	case int64(len(data)) > limit:
		return nil, trust.ErrTooLarge
	}

	return data, nil
}

type Update struct {
	Name      string
	Builtin   []byte
	Now       int64
	State     []byte
	Want      string
	WantState []byte
	Sources   []trust.Fetcher
}

type Load struct {
	Name    string
	State   []byte
	Builtin []byte
	Now     int64
	Want    string
}

type Adopt struct {
	Name      string
	Saved     []byte
	Builtin   []byte
	Built     int64
	Want      string
	WantState []byte
}

type Vectors struct{ translogtest.Vectors }

func New(fsys fs.FS) Vectors { return Vectors{translogtest.Vectors{FS: fsys}} }

func optional(vec Vectors, name string) ([]byte, error) {
	if name == removed {
		return nil, nil
	}

	return readFile(vec, name)
}

func baseTree(vec Vectors) (map[string][]byte, error) {
	files := map[string][]byte{}

	err := fs.WalkDir(vec.FS, base, func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return walkErr
		}

		data, err := readFile(vec, name)
		files[strings.TrimPrefix(name, base+"/")] = data

		return err
	})
	if err != nil {
		return nil, fmt.Errorf("trusttest: base tree: %w", err)
	}

	return files, nil
}

func sourcesOf(vec Vectors, cell string) ([]trust.Fetcher, error) {
	tree, err := baseTree(vec)
	if err != nil {
		return nil, err
	}

	sources := []*Source{{Files: tree, Down: map[string]bool{}}}

	if cell == removed {
		return []trust.Fetcher{sources[0]}, nil
	}

	for item := range strings.SplitSeq(cell, ",") {
		sources, err = override(vec, sources, tree, item)
		if err != nil {
			return nil, err
		}
	}

	out := make([]trust.Fetcher, len(sources))
	for index, source := range sources {
		out[index] = source
	}

	return out, nil
}

func override(
	vec Vectors,
	sources []*Source,
	tree map[string][]byte,
	item string,
) ([]*Source, error) {
	target, file, found := strings.Cut(item, "=")
	which := 0

	if strings.HasPrefix(target, secondMark) {
		number, path, _ := strings.Cut(target[1:], ":")

		index, err := strconv.Atoi(number)
		if err != nil || index < 2 {
			return nil, fmt.Errorf("%w: %s", ErrOverride, item)
		}

		for len(sources) < index {
			sources = append(sources, &Source{Files: cloneFiles(tree), Down: map[string]bool{}})
		}

		which, target = index-1, path
	}

	if !found {
		return sources, nil
	}

	return sources, apply(vec, sources[which], target, file)
}

func apply(vec Vectors, source *Source, path, file string) error {
	switch file {
	case removed:
		delete(source.Files, path)
	case unreached:
		source.Down[path] = true
	default:
		data, err := readFile(vec, file)
		if err != nil {
			return err
		}

		source.Files[path] = data
	}

	return nil
}

func cloneFiles(files map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(files))
	maps.Copy(out, files)

	return out
}

func column(table translogtest.Table, name string) int {
	for index, have := range table.Columns {
		if have == name {
			return index
		}
	}

	return -1
}

func (vec Vectors) Updates() ([]Update, error) {
	table, err := tableOf(vec, "update.tsv")
	if err != nil {
		return nil, err
	}

	var out []Update

	for _, row := range table.Rows {
		cell := func(name string) string { return row[column(table, name)] }
		item := Update{Name: row[0], Want: cell("want")}

		item.Now, err = strconv.ParseInt(cell("now"), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("trusttest: %s: %w", row[0], err)
		}

		for _, load := range []struct {
			into *[]byte
			name string
		}{{&item.Builtin, "builtin"}, {&item.State, "state"}, {&item.WantState, "want state"}} {
			*load.into, err = optional(vec, cell(load.name))
			if err != nil {
				return nil, err
			}
		}

		item.Sources, err = sourcesOf(vec, cell("overrides"))
		if err != nil {
			return nil, err
		}

		out = append(out, item)
	}

	return out, nil
}

func (vec Vectors) Loads() ([]Load, error) {
	table, err := tableOf(vec, "load.tsv")
	if err != nil {
		return nil, err
	}

	var out []Load

	for _, row := range table.Rows {
		item := Load{Name: row[0], Want: row[column(table, "want")]}

		item.State, err = readFile(vec, row[column(table, "state")])
		if err != nil {
			return nil, err
		}

		item.Builtin, err = readFile(vec, row[column(table, "builtin")])
		if err != nil {
			return nil, err
		}

		item.Now, err = strconv.ParseInt(row[column(table, "now")], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("trusttest: %s: %w", row[0], err)
		}

		out = append(out, item)
	}

	return out, nil
}

func (vec Vectors) Adopts() ([]Adopt, error) {
	table, err := tableOf(vec, "adopt.tsv")
	if err != nil {
		return nil, err
	}

	var out []Adopt

	for _, row := range table.Rows {
		cell := func(name string) string { return row[column(table, name)] }
		item := Adopt{Name: row[0], Want: cell("want")}

		item.Built, err = strconv.ParseInt(cell("built"), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("trusttest: %s: %w", row[0], err)
		}

		for _, load := range []struct {
			into *[]byte
			name string
		}{{&item.Saved, "saved"}, {&item.Builtin, "builtin"}, {&item.WantState, "state"}} {
			*load.into, err = optional(vec, cell(load.name))
			if err != nil {
				return nil, err
			}
		}

		out = append(out, item)
	}

	return out, nil
}

func readFile(vec Vectors, name string) ([]byte, error) {
	data, err := vec.Read(name)
	if err != nil {
		return nil, fmt.Errorf("trusttest: %w", err)
	}

	return data, nil
}

func tableOf(vec Vectors, name string) (translogtest.Table, error) {
	table, err := vec.Table(name)
	if err != nil {
		return table, fmt.Errorf("trusttest: %w", err)
	}

	return table, nil
}
