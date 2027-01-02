package cargolist //nolint:revive // one package holds the whole public surface

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/rattlery/core/manifest"
)

const MaxArchive = 44 << 20

var ErrTooLarge = errors.New("cargolist: the archive is too large")

type Release struct {
	Version, SHA256 string
	Reason          string
	Entry           []byte
	Yanked          bool
}

type Package struct {
	Name        string
	Repository  string
	Releases    []Release
	Quarantined bool
}

// Store is the served list. Read answers fs.ErrNotExist only for a clear "not found", and an error for a file
// over the limit.
type Store interface {
	Read(ctx context.Context, name string, most int) ([]byte, error)
	Write(ctx context.Context, name string, data []byte) error
}

type Lister struct {
	Store   Store
	Archive func(ctx context.Context, sha256 string) ([]byte, error)
	Base    string
	First   bool
}

type Outcome struct {
	Name, Short string
	Added       string
	Hold        *HoldError
	Err         error
	Notes       []string
	Marks       int
}

type Built struct {
	Path      string
	Line, Zip []byte
	Archive   []byte
	Notes     []string
}

var (
	versions  = regexp.MustCompile(`^(0|[1-9]\d{0,8})(\.(0|[1-9]\d{0,8})){2}$`)
	addresses = regexp.MustCompile(`^https://[a-z0-9.-]+(/[A-Za-z0-9._~%-]*)*$`)
	includes  = regexp.MustCompile(`include(?:_str|_bytes)?!\s*\(\s*"([^"\n]*)"`)
)

var (
	errBase   = errors.New("cargolist: the base has to be an https address that ends in a slash")
	errLost   = errors.New("cargolist: search.json names the package, and its file is not found")
	errOther  = errors.New("cargolist: a zip with other bytes is there")
	errNoList = errors.New("cargolist: no search.json is there, and this is not the first run")
	errPanic  = errors.New("cargolist: this package broke the run")
)

func PackagePath(short string) string {
	folder := short[:min(len(short), 2)] //nolint:mnd // two characters

	return path.Join("packages", folder, short+".json")
}

func zipPath(full, short, version string) string {
	return path.Join("archives", strings.Split(full, "/")[1], short+"-"+version+".zip")
}

func own(full string) bool {
	return strings.HasPrefix(full, ownPrefix)
}

func dataFiles(files map[string][]byte) error {
	source := func(name string) bool { return path.Ext(name) == ".rs" || path.Ext(name) == ".rt" }

	for _, name := range slices.Sorted(maps.Keys(files)) {
		if !source(name) {
			continue
		}

		for text := range strings.Lines(string(files[name])) {
			code, _, _ := strings.Cut(text, "//")
			for _, match := range includes.FindAllStringSubmatch(code, -1) {
				if !source(match[1]) && path.Ext(match[1]) != ".antt" {
					return hold(RowDataFile, name+" includes "+match[1])
				}
			}
		}
	}

	return nil
}

func licenceText(files map[string][]byte) bool {
	for name := range files {
		base := strings.ToUpper(path.Base(name))
		for _, start := range []string{"LICENSE", "LICENCE", "COPYING"} {
			if strings.HasPrefix(base, start) {
				return true
			}
		}
	}

	return false
}

func (l *Lister) Build(ctx context.Context, pkg *Package, release *Release) (*Built, error) {
	short, err := ShortName(pkg.Name)
	if err != nil {
		return nil, err
	}

	if !versions.MatchString(release.Version) {
		return nil, hold(RowName, release.Version+" is not three numbers")
	}

	data, err := l.Archive(ctx, release.SHA256)
	if errors.Is(err, ErrTooLarge) {
		return nil, hold(RowSize, "the archive is too large")
	}

	if err != nil {
		return nil, fmt.Errorf("cargolist: the archive of %s: %w", pkg.Name, err)
	}

	src, err := readSource(data, pkg.Name, short, release)
	if err != nil {
		return nil, err
	}

	err = dataFiles(src.files)
	if err != nil {
		return nil, err
	}

	made, err := translate(src)
	if err != nil {
		return nil, err
	}

	built, err := l.pack(pkg, short, release, src, made)
	if err != nil {
		return nil, err
	}

	built.Archive = data
	if !licenceText(src.files) {
		built.Notes = append(built.Notes, "the archive holds no licence text")
	}

	return built, nil
}

type run struct {
	lister  *Lister
	names   names
	entries map[string]found
	search  []byte
}

func (r *run) read(ctx context.Context, name string, most int) ([]byte, error) {
	data, err := r.lister.Store.Read(ctx, name, most)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, fmt.Errorf("cargolist: read %s: %w", name, err)
	}

	return append([]byte{}, data...), nil
}

func (r *run) write(ctx context.Context, name string, data []byte) error {
	err := r.lister.Store.Write(ctx, name, data)
	if err != nil {
		return fmt.Errorf("cargolist: write %s: %w", name, err)
	}

	return nil
}

func (r *run) converge(ctx context.Context, name string, data []byte) error {
	served, err := r.read(ctx, name, maxSearch)
	if err != nil || served != nil && bytes.Equal(served, data) {
		return err
	}

	return r.write(ctx, name, data)
}

func (l *Lister) Run(ctx context.Context, packages []Package) ([]Outcome, error) {
	pass, err := l.open(ctx, packages)
	if err != nil {
		return nil, err
	}

	outcomes := make([]Outcome, 0, len(packages))

	for i := range packages {
		if ctx.Err() != nil {
			return outcomes, fmt.Errorf("cargolist: %w", ctx.Err())
		}

		outcomes = append(outcomes, pass.one(ctx, &packages[i]))
	}

	return outcomes, pass.finish(ctx)
}

func (l *Lister) open(ctx context.Context, packages []Package) (*run, error) {
	address, err := url.Parse(l.Base)
	if err != nil || address.Scheme != "https" || !strings.HasSuffix(l.Base, "/") {
		return nil, errBase
	}

	pass := &run{lister: l, names: names{}, entries: map[string]found{}, search: nil}

	err = pass.readSearch(ctx)
	if err != nil {
		return nil, err
	}

	for _, short := range slices.Sorted(maps.Keys(pass.entries)) {
		pass.names.claim(short, addressOf(pass.entries[short].Description))
	}

	for i := range packages {
		short, err := ShortName(packages[i].Name)
		if err == nil {
			pass.names.claim(short, packages[i].Name)
		}
	}

	return pass, nil
}

func (r *run) readSearch(ctx context.Context) error {
	var err error

	r.search, err = r.read(ctx, searchFile, maxSearch)
	if err != nil {
		return err
	}

	if r.search == nil {
		if r.lister.First {
			return nil
		}

		return errNoList
	}

	r.entries, err = parseSearch(r.search)

	return err
}

func (l *Lister) pack(
	pkg *Package,
	short string,
	release *Release,
	src *source,
	made translation,
) (*Built, error) {
	packed, err := zipped(short+"-"+release.Version, made.files)
	if err != nil {
		return nil, err
	}

	if len(packed) > maxZip {
		return nil, hold(RowSize, "the zip is over 32 MiB")
	}

	repository := pkg.Repository
	if len(repository) > maxURL || !addresses.MatchString(repository) {
		repository = ""
	}

	file := zipPath(pkg.Name, short, release.Version)
	sum := sha256.Sum256(packed)

	line, err := encode(versionLine{
		T:           kindVersion,
		Vers:        release.Version,
		URL:         l.Base + file,
		Sha256:      hex.EncodeToString(sum[:]),
		Size:        len(packed),
		Crates:      made.crates,
		Requires:    struct{}{},
		Description: describe(src.meta.Description, pkg.Name),
		License:     src.meta.License,
		Repository:  repository,
		Imported:    !own(pkg.Name),
	})
	if err != nil {
		return nil, err
	}

	if len(line) > maxLine+1 {
		return nil, hold(RowSize, "the line is over 4 KiB")
	}

	return &Built{Path: file, Line: line, Zip: packed, Archive: nil, Notes: nil}, nil
}

func (r *run) finish(ctx context.Context) error {
	address, err := url.Parse(r.lister.Base)
	if err != nil {
		return errBase
	}

	text, entries, err := searchText(r.entries)
	if err != nil {
		return err
	}

	html, err := page(r.lister.Base, entries)
	if err != nil {
		return err
	}

	for _, file := range []struct {
		name string
		data []byte
	}{
		{"config.json", []byte("{\"schema\":1}\n")},
		{"hosts.txt", []byte(address.Host + "\n")},
		{"reserved.txt", []byte(reserved)},
		{searchFile, text},
		{pageFile, html},
	} {
		err = r.converge(ctx, file.name, file.data)
		if err != nil {
			return err
		}
	}

	return nil
}

func (r *run) one(ctx context.Context, pkg *Package) Outcome {
	out := Outcome{Name: pkg.Name, Short: "", Added: "", Hold: nil, Err: nil, Notes: nil, Marks: 0}
	r.guarded(ctx, pkg, &out)

	return out
}

func (r *run) guarded(ctx context.Context, pkg *Package, out *Outcome) {
	defer func() {
		if caught := recover(); caught != nil {
			out.Err = fmt.Errorf("%w: %v", errPanic, caught)
		}
	}()

	err := r.update(ctx, pkg, out)

	var held *HoldError

	switch {
	case errors.As(err, &held):
		out.Hold = held
	case err != nil:
		out.Err = err
	default:
	}
}

type change struct {
	held         error
	release      *Release
	built        *Built
	short        string
	old, updated []byte
	marks        int
}

func (r *run) update(ctx context.Context, pkg *Package, out *Outcome) error {
	short, err := ShortName(pkg.Name)
	if err != nil {
		return err
	}

	out.Short = short

	err = r.names.check(short, pkg.Name)
	if err != nil {
		return err
	}

	next, err := r.plan(ctx, pkg, short)
	if err != nil {
		return err
	}

	if len(next.updated) > 0 {
		err = r.apply(ctx, pkg, next)
		if err != nil {
			return err
		}
	}

	out.Marks = next.marks
	if next.built != nil {
		out.Added, out.Notes = next.release.Version, next.built.Notes
	}

	return next.held
}

func (r *run) served(ctx context.Context, pkg *Package, short string) ([]byte, listed, error) {
	var none listed

	old, err := r.read(ctx, PackagePath(short), maxPackageFile)
	if err != nil {
		return nil, none, err
	}

	if _, named := r.entries[short]; old == nil && named {
		return nil, none, errLost
	}

	list, err := parseFile(old)
	if err != nil {
		return nil, none, err
	}

	for _, description := range list.descriptions {
		if addressOf(description) != pkg.Name {
			return nil, none, hold(RowTakenName, short+" has lines of "+addressOf(description))
		}
	}

	return old, list, nil
}

func marks(pkg *Package, list *listed) ([]byte, error) {
	var lines []byte

	for i := range pkg.Releases {
		release := &pkg.Releases[i]
		want := release.Yanked || pkg.Quarantined

		if _, known := list.descriptions[release.Version]; !known ||
			want == list.yanked[release.Version] {
			continue
		}

		var record any = unyankLine{T: kindUnyank, Vers: release.Version}

		if want {
			text := quarantinedText
			if !pkg.Quarantined {
				text = reason(release)
			}

			record = yankLine{T: kindYank, Vers: release.Version, Reason: text}
		}

		text, err := encode(record)
		if err != nil {
			return nil, err
		}

		list.yanked[release.Version] = want

		lines = append(lines, text...)
	}

	return lines, nil
}

func newest(pkg *Package) *Release {
	var best, odd *Release

	for i := range pkg.Releases {
		release := &pkg.Releases[i]

		switch {
		case release.Yanked:
		case !versions.MatchString(release.Version):
			odd = release
		case best == nil || manifest.CompareVersions(release.Version, best.Version) > 0:
			best = release
		default:
		}
	}

	if best == nil {
		return odd
	}

	return best
}

func (r *run) plan(ctx context.Context, pkg *Package, short string) (*change, error) {
	old, list, err := r.served(ctx, pkg, short)
	if err != nil {
		return nil, err
	}

	lines, err := marks(pkg, &list)
	if err != nil {
		return nil, err
	}

	next := &change{
		short:   short,
		old:     old,
		updated: old,
		release: nil,
		built:   nil,
		marks:   bytes.Count(lines, []byte("\n")),
		held:    nil,
	}
	r.choose(ctx, pkg, &list, next)

	if len(old) == 0 && next.built == nil {
		return next, nil
	}

	if len(old) == 0 {
		lines, err = encode(
			ownersLine{T: "owners", Github: []owner{{ID: ownerID, Login: ownerLogin}}},
		)
		if err != nil {
			return nil, err
		}
	}

	next.add(lines)

	return next, nil
}

func (r *run) choose(ctx context.Context, pkg *Package, list *listed, next *change) {
	if pkg.Quarantined {
		next.held = hold(RowQuarantined, "")

		return
	}

	best := newest(pkg)
	if best != nil && list.wants(best.Version) {
		next.release = best
		next.built, next.held = r.lister.Build(ctx, pkg, best)
	}
}

func (c *change) add(lines []byte) {
	if c.built != nil {
		if len(c.old)+len(lines)+len(c.built.Line) > maxPackageFile {
			c.built, c.held = nil, hold(RowSize, "the package file would be over 1 MiB")
		} else {
			lines = append(lines, c.built.Line...)
		}
	}

	c.updated = append(bytes.Clone(c.old), lines...)
}

func (r *run) proposed(pkg *Package, next *change, search []byte) *proposal {
	out := &proposal{
		full: pkg.Name, base: r.lister.Base, quarantined: pkg.Quarantined,
		old: next.old, updated: next.updated, oldSearch: r.search, newSearch: search,
		zip: nil, archive: nil, entry: nil,
	}
	if next.built != nil {
		out.zip, out.archive, out.entry = next.built.Zip, next.built.Archive, next.release.Entry
	}

	return out
}

func (r *run) apply(ctx context.Context, pkg *Package, next *change) error {
	list, err := parseFile(next.updated)
	if err != nil {
		return err
	}

	vers, yanked := list.newest()
	if vers == "" {
		return nil
	}

	entries := maps.Clone(r.entries)
	entries[next.short] = found{
		Name:        next.short,
		Version:     vers,
		Yanked:      yanked,
		Description: list.descriptions[vers],
		From:        "",
	}

	text, all, err := searchText(entries)
	if err != nil {
		return err
	}

	if next.unchanged() && bytes.Equal(text, r.search) {
		return nil
	}

	err = check(r.proposed(pkg, next, text))
	if err != nil {
		return err
	}

	html, err := page(r.lister.Base, all)
	if err != nil {
		return err
	}

	err = r.save(ctx, next)
	if err != nil {
		return err
	}

	err = r.write(ctx, searchFile, text)
	if err != nil {
		return err
	}

	r.entries, r.search = entries, text

	return r.write(ctx, pageFile, html)
}

func (c *change) unchanged() bool {
	return c.built == nil && bytes.Equal(c.updated, c.old)
}

func (r *run) saveZip(ctx context.Context, built *Built) error {
	served, err := r.read(ctx, built.Path, maxZip)

	switch {
	case err != nil:
		return err
	case served == nil:
		return r.write(ctx, built.Path, built.Zip)
	case !bytes.Equal(served, built.Zip):
		return errOther
	default:
		return nil
	}
}

func (r *run) save(ctx context.Context, next *change) error {
	if next.built != nil {
		err := r.saveZip(ctx, next.built)
		if err != nil {
			return err
		}
	}

	if bytes.Equal(next.updated, next.old) {
		return nil
	}

	return r.write(ctx, PackagePath(next.short), next.updated)
}

type Front struct {
	Search, Page []byte
}

func Index(base string, files map[string][]byte) (Front, error) {
	var none Front

	entries := map[string]found{}

	for short, data := range files {
		list, err := parseFile(data)
		if err != nil {
			return none, err
		}

		vers, yanked := list.newest()
		if vers != "" {
			entries[short] = found{
				Name:        short,
				Version:     vers,
				Yanked:      yanked,
				Description: list.descriptions[vers],
				From:        "",
			}
		}
	}

	search, all, err := searchText(entries)
	if err != nil {
		return none, err
	}

	html, err := page(base, all)
	if err != nil {
		return none, err
	}

	return Front{Search: search, Page: html}, nil
}
