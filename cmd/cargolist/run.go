package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"

	"github.com/rattlery/core/cargolist"
)

const (
	maxFile = 16 << 20
	maxZip  = 32 << 20
)

type overlay struct {
	folder *os.Root
	served string
}

func (o *overlay) Read(ctx context.Context, name string, most int) ([]byte, error) {
	data, err := o.folder.ReadFile(name)

	switch {
	case errors.Is(err, fs.ErrNotExist):
		return get(ctx, o.served+name, most)
	case err != nil:
		return nil, fmt.Errorf("cargolist: %w", err)
	case len(data) > most:
		return nil, errLarge
	default:
		return data, nil
	}
}

func (o *overlay) Write(_ context.Context, name string, data []byte) error {
	err := o.folder.MkdirAll(path.Dir(name), perFolder)
	if err == nil {
		err = o.folder.WriteFile(name, data, perFile)
	}

	if err != nil {
		return fmt.Errorf("cargolist: %w", err)
	}

	return nil
}

func build(
	ctx context.Context,
	from *source,
	packages []cargolist.Package,
	folder string,
	first bool,
	out io.Writer,
) error {
	clean := filepath.Clean(folder)

	err := os.MkdirAll(clean, perFolder) //nolint:gosec // the operator's
	if err != nil {
		return fmt.Errorf("cargolist: %w", err)
	}

	root, err := os.OpenRoot(folder)
	if err != nil {
		return fmt.Errorf("cargolist: %w", err)
	}

	defer func() { _ = root.Close() }() //nolint:errcheck // every write has already answered

	base := from.files + listFolder
	lister := &cargolist.Lister{
		Store: &overlay{
			folder: root,
			served: base,
		},
		Archive: from.archive,
		Base:    base,
		First:   first,
	}

	outcomes, err := lister.Run(ctx, packages)
	if err != nil {
		return fmt.Errorf("cargolist: %w", err)
	}

	return report(outcomes, out)
}

func report(outcomes []cargolist.Outcome, out io.Writer) error {
	held := map[cargolist.Row]int{}

	var failed error

	for _, one := range outcomes {
		if one.Added != "" {
			sayf(out, "added %s %s", one.Name, one.Added)
		}

		if one.Marks > 0 {
			sayf(out, "marked %s: %d lines", one.Name, one.Marks)
		}

		for _, note := range one.Notes {
			sayf(out, "note %s: %s", one.Name, note)
		}

		if one.Hold != nil {
			held[one.Hold.Rule.Row]++

			sayf(out, "held %s: %s", one.Name, one.Hold)
		}

		problem := sayFailure(one.Name, one.Err, out)
		if problem != nil {
			failed = problem
		}
	}

	for _, rule := range cargolist.Rules() {
		if held[rule.Row] > 0 {
			sayf(out, "%d held: %s", held[rule.Row], rule.Text)
		}
	}

	sayf(out, "%d packages", len(outcomes))

	return failed
}

func sayFailure(name string, err error, out io.Writer) error {
	switch {
	case errors.Is(err, errOurs):
		sayf(out, "held %s: %v", name, errOurs)
	case err != nil:
		sayf(out, "failed %s: %v", name, err)

		return errFailed
	default:
	}

	return nil
}

func sayf(out io.Writer, format string, args ...any) {
	quoted := fmt.Sprintf("%q", fmt.Sprintf(format, args...))
	text := quoted[1 : len(quoted)-1]
	_, _ = fmt.Fprintln(out, text) //nolint:errcheck // a report
}

type comparison struct {
	from                  *source
	out                   io.Writer
	files                 map[string][]byte
	lines, zips, differed int
}

func (c *comparison) differsf(format string, args ...any) {
	c.differed++

	sayf(c.out, "differs: "+format, args...)
}

func compare(ctx context.Context, from *source, packages []cargolist.Package, out io.Writer) error {
	tally := &comparison{
		from:     from,
		out:      out,
		files:    map[string][]byte{},
		lines:    0,
		zips:     0,
		differed: 0,
	}
	base := from.files + listFolder

	for i := range packages {
		err := tally.one(ctx, &packages[i])
		if err != nil {
			return err
		}
	}

	err := tally.index(ctx, base)
	if err != nil {
		return err
	}

	sayf(out, "%d package files, %d lines and %d zips the same, %d differences",
		len(tally.files), tally.lines, tally.zips, tally.differed)

	if tally.differed > 0 {
		return errDiffers
	}

	return nil
}

func (c *comparison) index(ctx context.Context, base string) error {
	front, err := cargolist.Index(base, c.files)
	if err != nil {
		return fmt.Errorf("cargolist: %w", err)
	}

	built := map[string][]byte{"search.json": front.Search, "index.html": front.Page}

	for _, name := range slices.Sorted(maps.Keys(built)) {
		served, err := get(ctx, base+name, maxFile)
		if err != nil {
			return err
		}

		if !bytes.Equal(served, built[name]) {
			c.differsf("%s", name)
		}
	}

	return nil
}

func (c *comparison) one(ctx context.Context, pkg *cargolist.Package) error {
	short, err := cargolist.ShortName(pkg.Name)
	if err != nil {
		return nil // a package without a short name has no file
	}

	base := c.from.files + listFolder

	data, err := get(ctx, base+cargolist.PackagePath(short), maxFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}

	if err != nil || c.files[short] != nil {
		return err
	}

	c.files[short] = data
	lister := &cargolist.Lister{Store: nil, Archive: c.from.archive, Base: base, First: false}

	for line := range bytes.Lines(data) {
		err = c.line(ctx, lister, pkg, line)
		if err != nil {
			return err
		}
	}

	return nil
}

func (c *comparison) line(
	ctx context.Context, lister *cargolist.Lister, pkg *cargolist.Package, line []byte,
) error {
	var served struct {
		T    string `json:"t"`
		Vers string `json:"vers"`
		Sha  string `json:"sha256"`
		Size int    `json:"size"`
	}

	err := json.Unmarshal(line, &served)
	if err != nil {
		return fmt.Errorf("cargolist: a line of %s: %w", pkg.Name, err)
	}

	if served.T != "version" {
		return nil
	}

	index := slices.IndexFunc(
		pkg.Releases,
		func(r cargolist.Release) bool { return r.Version == served.Vers },
	)
	if index < 0 {
		c.differsf("%s %s is served and not in the log", pkg.Name, served.Vers)

		return nil
	}

	built, err := lister.Build(ctx, pkg, &pkg.Releases[index])
	if err != nil {
		c.differsf("%s %s is not built: %v", pkg.Name, served.Vers, err)

		return nil
	}

	if bytes.Equal(built.Line, line) {
		c.lines++
	} else {
		c.differsf("the line of %s %s, built as %s", pkg.Name, served.Vers, built.Line)
	}

	zip, err := get(ctx, c.from.files+listFolder+built.Path, maxZip)
	if err != nil {
		return err
	}

	sum := sha256.Sum256(zip)

	if bytes.Equal(zip, built.Zip) && served.Sha == hex.EncodeToString(sum[:]) &&
		served.Size == len(zip) {
		c.zips++
	} else {
		c.differsf("the zip of %s %s", pkg.Name, served.Vers)
	}

	return nil
}
