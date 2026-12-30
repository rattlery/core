package envrun

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	// Any user of the image may write here: the container is thrown away.
	openDir   = 0o777
	openFile  = 0o666
	execBits  = 0o111
	buildNote = "DO_NOT_BUILD_HERE"
)

var errOutside = errors.New("a link leaves the package, Bazel's output and the pinned Rattle")

// copier writes a folder of the host as a tar stream, following only links that stay in roots.
type copier struct {
	out *tar.Writer
	// sent is where each resolved path already stands in this folder.
	sent  map[string]string
	roots []string
}

func within(roots []string, name string) bool {
	return slices.ContainsFunc(roots, func(root string) bool {
		rel, err := filepath.Rel(root, name)

		return err == nil && filepath.IsLocal(rel)
	})
}

// outputRoots are the folders that the links in runfiles may lead to.
func outputRoots(runfiles string) []string {
	roots := []string{runfiles}

	base, _, found := strings.Cut(filepath.ToSlash(runfiles), "/execroot/")
	if !found {
		return roots
	}

	base = filepath.FromSlash(base)
	more := []string{
		base,
		filepath.Join(base, "install"),
		filepath.Join(filepath.Dir(base), "cache", "repos"),
	}

	// Bazel notes there which workspace the output tree is for.
	note, err := os.ReadFile(filepath.Join(base, buildNote)) //nolint:gosec // Bazel's own file
	if err == nil {
		more = append(more, strings.TrimSpace(string(note)))
	}

	for _, name := range more {
		resolved, err := filepath.EvalSymlinks(name)
		if err == nil && filepath.IsAbs(resolved) {
			roots = append(roots, resolved)
		}
	}

	return roots
}

func (c *copier) add(ctx context.Context, host, name string, above []string) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("copy: %w", err)
	}

	resolved, err := filepath.EvalSymlinks(host)
	if err != nil {
		return unresolved(host, name, err)
	}

	if !within(c.roots, resolved) {
		return fmt.Errorf("%w: %s", errOutside, name)
	}

	info, err := os.Stat(resolved)
	if err != nil {
		return fmt.Errorf("copy %s: %w", name, err)
	}

	first, again := c.sent[resolved]

	switch {
	case info.IsDir() && slices.Contains(above, resolved),
		!info.IsDir() && !info.Mode().IsRegular():
		return fmt.Errorf("%w: %s is a loop or no plain file", errOutside, name)
	case again:
		// Links that fan out would otherwise send the same content without end.
		return c.link(first, name)
	}

	c.sent[resolved] = name

	if info.IsDir() {
		return c.folder(ctx, resolved, name, append(above, resolved))
	}

	return c.file(resolved, name)
}

// unresolved skips what leads nowhere: there is nothing to copy.
func unresolved(host, name string, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}

	info, statErr := os.Lstat(host)
	if statErr == nil && info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		return fmt.Errorf("%w: %s is a link that cannot be followed", errOutside, name)
	}

	return fmt.Errorf("copy %s: %w", name, err)
}

func (c *copier) link(first, name string) error {
	target, err := filepath.Rel(filepath.FromSlash(path.Dir(name)), filepath.FromSlash(first))
	if err != nil {
		return fmt.Errorf("copy %s: %w", name, err)
	}

	var head tar.Header

	head.Typeflag, head.Name, head.Linkname = tar.TypeSymlink, name, filepath.ToSlash(target)

	err = c.out.WriteHeader(&head)
	if err != nil {
		return fmt.Errorf("copy %s: %w", name, err)
	}

	return nil
}

func (c *copier) folder(ctx context.Context, host, name string, above []string) error {
	err := c.head(tar.TypeDir, name+"/", openDir, 0)
	if err != nil {
		return err
	}

	entries, err := c.list(host)
	if err != nil {
		return fmt.Errorf("copy %s: %w", name, err)
	}

	for _, entry := range entries {
		err = c.add(ctx, filepath.Join(host, entry.Name()), path.Join(name, entry.Name()), above)
		if err != nil {
			return err
		}
	}

	return nil
}

// open refuses a path that was swapped for a link out of its root after the check.
func (c *copier) open(resolved string) (*os.File, error) {
	for _, root := range c.roots {
		rel, err := filepath.Rel(root, resolved)
		if err == nil && filepath.IsLocal(rel) {
			return os.OpenInRoot(root, rel) //nolint:wrapcheck // the callers name the copy
		}
	}

	return nil, errOutside
}

func (c *copier) list(host string) ([]fs.DirEntry, error) {
	dir, err := c.open(host)
	if err != nil {
		return nil, err
	}

	defer dir.Close() //nolint:errcheck // only read

	entries, err := dir.ReadDir(-1)

	slices.SortFunc(entries, func(a, b fs.DirEntry) int {
		return strings.Compare(a.Name(), b.Name())
	})

	return entries, err //nolint:wrapcheck // the caller names the copy
}

func (c *copier) head(kind byte, name string, mode, size int64) error {
	var head tar.Header

	head.Typeflag, head.Name, head.Mode, head.Size = kind, name, mode, size

	err := c.out.WriteHeader(&head)
	if err != nil {
		return fmt.Errorf("copy %s: %w", name, err)
	}

	return nil
}

func (c *copier) file(host, name string) error {
	from, err := c.open(host)
	if err != nil {
		return fmt.Errorf("copy %s: %w", name, err)
	}

	defer from.Close() //nolint:errcheck // only read

	info, err := from.Stat()
	if err != nil {
		return fmt.Errorf("copy %s: %w", name, err)
	}

	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is no plain file", errOutside, name)
	}

	mode := int64(openFile)
	if info.Mode()&execBits != 0 {
		mode |= execBits
	}

	err = c.head(tar.TypeReg, name, mode, info.Size())
	if err != nil {
		return err
	}

	_, err = io.CopyN(c.out, from, info.Size())
	if err != nil {
		return fmt.Errorf("copy %s: %w", name, err)
	}

	return nil
}

type source struct {
	host, name string
	roots      []string
}

// send copies folders of the host into the container, each under its name from the root.
func (r *runner) send(ctx context.Context, sources []source) failure {
	read, write := io.Pipe()
	packed := make(chan error, 1)

	go func() {
		err := pack(ctx, write, sources)
		_ = write.CloseWithError(err)

		packed <- err
	}()

	err := r.engine.feed(ctx, read, "cp", "-", r.name+":/")

	_ = read.Close() //nolint:errcheck // unblocks pack where the engine stopped reading

	packErr := <-packed

	switch {
	case errors.Is(packErr, errOutside):
		return failed(ReasonUnsupported, packErr.Error())
	case err != nil:
		return why(ctx, ReasonOurFault, "copy into the container", err)
	case packErr != nil:
		return why(ctx, ReasonOurFault, "read the files to copy", packErr)
	default:
		return passed()
	}
}

func pack(ctx context.Context, to io.Writer, sources []source) error {
	out := tar.NewWriter(to)

	for _, from := range sources {
		host, err := filepath.EvalSymlinks(from.host)
		if err != nil {
			return fmt.Errorf("copy %s: %w", from.name, err)
		}

		one := &copier{out: out, roots: from.roots, sent: map[string]string{}}

		err = one.add(ctx, host, from.name, nil)
		if err != nil {
			return err
		}
	}

	err := out.Close()
	if err != nil {
		return fmt.Errorf("copy: %w", err)
	}

	return nil
}

func (r *runner) copyPackage(ctx context.Context) failure {
	dir, err := resolve(r.cfg.PackageDir)
	if err != nil {
		return failed(ReasonOurFault, err.Error())
	}

	return r.send(ctx, []source{{host: dir, name: workDir[1:], roots: []string{dir}}})
}

func (r *runner) copyTests(ctx context.Context) failure {
	dir, err := resolve(r.cfg.PackageDir)
	if err != nil {
		return failed(ReasonOurFault, err.Error())
	}

	extra := []string{dir}

	if r.cfg.Toolchain != "" {
		rattle, err := resolve(r.cfg.Toolchain)
		if err != nil {
			return failed(ReasonOurFault, err.Error())
		}

		extra = append(extra, rattle)
	}

	sources := make([]source, 0, len(r.cfg.Tests))

	for place, test := range r.cfg.Tests {
		runfiles, err := resolve(test.Runfiles)
		// A test that did not build has none. It fails alone, in runTests.
		if errors.Is(err, fs.ErrNotExist) {
			r.unbuilt[place] = true

			continue
		}

		if err != nil {
			return failed(ReasonOurFault, err.Error())
		}

		sources = append(sources, source{
			host: runfiles, name: testsDir[1:] + "/" + strconv.Itoa(place),
			roots: append(outputRoots(runfiles), extra...),
		})
	}

	if len(sources) == 0 {
		return passed()
	}

	return r.send(ctx, sources)
}

func resolve(name string) (string, error) {
	abs, err := filepath.Abs(name)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", name, err)
	}

	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", name, err)
	}

	return resolved, nil
}
