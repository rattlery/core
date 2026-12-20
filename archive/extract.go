//nolint:wrapcheck // the contract returns an error of the reader, writer or disk as it came
package archive

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/rattlery/core/manifest"
)

const (
	wideMode    = 0o755
	fileMode    = 0o644
	privateMode = 0o700
	randomBytes = 8
)

var (
	errNoName = errors.New("archive: the extraction path has no final name")
	errNoDir  = errors.New("archive: the parent of the extraction path is not a directory")
)

func Extract(src io.Reader, size int64, hash, into string) (Stats, error) {
	into = filepath.Clean(into)

	err := checkInto(into)
	if err != nil {
		return Stats{}, err
	}

	if !sizeOK(size) {
		return Stats{}, CodeBadSize
	}

	tmp, err := makeSibling(into)
	if err != nil {
		return Stats{}, err
	}

	stats, err := unpack(src, size, hash, tmp, into)
	if err != nil {
		return Stats{}, joined(err, os.RemoveAll(tmp))
	}

	return stats, nil
}

func first(err, other error) error {
	if err != nil {
		return err
	}

	return other
}

func joined(first, second error) error {
	if second == nil {
		return first
	}

	if first == nil {
		return second
	}

	return errors.Join(first, second)
}

func checkInto(into string) error {
	base, parent := filepath.Base(into), filepath.Dir(into)
	if base == "." || base == ".." || parent == into || base == string(filepath.Separator) {
		return fmt.Errorf("%w: %s", errNoName, into)
	}

	_, err := os.Lstat(into)
	if err == nil {
		return fmt.Errorf("archive: %s: %w", into, fs.ErrExist)
	}

	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	info, err := os.Stat(parent)
	if err != nil {
		return err
	}

	if !info.IsDir() {
		return fmt.Errorf("%w: %s", errNoDir, parent)
	}

	return nil
}

func makeSibling(into string) (string, error) {
	var random [randomBytes]byte

	_, err := rand.Read(random[:])
	if err != nil {
		return "", err
	}

	tmp := filepath.Join(
		filepath.Dir(into),
		"."+filepath.Base(into)+".rtly-"+hex.EncodeToString(random[:]),
	)

	err = os.Mkdir(tmp, privateMode)
	if err != nil {
		return "", err
	}

	//nolint:gosec // the directory is private, 0700 as the contract says
	err = os.Chmod(tmp, privateMode)
	if err != nil {
		return "", joined(err, os.RemoveAll(tmp))
	}

	return tmp, nil
}

func unpack(src io.Reader, size int64, hash, tmp, into string) (Stats, error) {
	root, err := os.OpenRoot(tmp)
	if err != nil {
		return Stats{}, err
	}

	snk := &disk{root: root, cur: nil, dirs: nil, prev: ""}

	sum, stats, err := scan(src, size, snk)
	if err == nil {
		err = syncDirs(root, snk.dirs)
	}

	err = first(first(err, snk.release()), root.Close())
	if err != nil {
		return Stats{}, err
	}

	want, perr := manifest.ParseHash(hash)
	if perr != nil || want != sum {
		return Stats{}, CodeHashMismatch
	}

	//nolint:gosec // the unpacked directory is read by the caller, as 0755 says
	err = os.Chmod(tmp, wideMode)
	if err != nil {
		return Stats{}, err
	}

	err = renameNew(tmp, into)
	if err != nil {
		return Stats{}, err
	}

	return stats, nil
}

type disk struct {
	root *os.Root
	cur  *os.File
	prev string
	dirs []string
}

func (d *disk) mkdir(name string) error {
	err := d.root.Mkdir(name, wideMode)
	if err != nil {
		return err
	}

	d.dirs = append(d.dirs, name)

	return d.root.Chmod(name, wideMode)
}

func (d *disk) begin(ent entry) error {
	for pos := range len(ent.path) {
		if ent.path[pos] != '/' || under(d.prev, ent.path[:pos]) {
			continue
		}

		err := d.mkdir(ent.path[:pos])
		if err != nil {
			return err
		}
	}

	d.prev = ent.path

	if ent.leaf == dirKind {
		return d.mkdir(ent.path)
	}

	mode := fs.FileMode(fileMode)
	if ent.leaf == execKind {
		mode = wideMode
	}

	file, err := d.root.OpenFile(ent.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	d.cur = file

	if err != nil {
		return err
	}

	return file.Chmod(mode)
}

func (d *disk) write(data []byte) error {
	_, err := d.cur.Write(data)

	return err
}

func (d *disk) end() error {
	if d.cur == nil {
		return nil
	}

	err := d.cur.Sync()

	return joined(err, d.release())
}

func (d *disk) release() error {
	if d.cur == nil {
		return nil
	}

	err := d.cur.Close()
	d.cur = nil

	return err
}
