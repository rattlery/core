//nolint:wrapcheck // the contract returns an error of the reader, writer or disk as it came
package archive

import (
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
)

func Write(out io.Writer, files fs.FS) error {
	items, err := collect(files)
	if err != nil {
		return err
	}

	err = check(items)
	if err != nil {
		return err
	}

	for _, item := range items {
		err = emit(out, files, item)
		if err != nil {
			return err
		}
	}

	_, err = out.Write(make([]byte, endBlocks*block))

	return err
}

func collect(files fs.FS) ([]entry, error) {
	var items []entry

	err := fs.WalkDir(files, ".", func(name string, dirEntry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case name == ".":
			return nil
		case dirEntry.Type().IsDir():
			items = append(items, entry{path: name, size: 0, leaf: dirKind})

			return nil
		case !dirEntry.Type().IsRegular():
			return CodeBadType
		}

		info, err := dirEntry.Info()
		if err != nil {
			return err
		}

		leaf := fileKind
		if info.Mode().Perm()&0o100 != 0 {
			leaf = execKind
		}

		items = append(items, entry{path: name, size: info.Size(), leaf: leaf})

		return nil
	})
	if err != nil {
		return nil, err
	}

	used := map[string]bool{}
	for _, item := range items {
		used[path.Dir(item.path)] = true
	}

	items = slices.DeleteFunc(
		items,
		func(item entry) bool { return item.leaf == dirKind && used[item.path] },
	)
	slices.SortFunc(items, func(a, b entry) int { return strings.Compare(a.path, b.path) })

	return items, nil
}

func check(items []entry) error {
	if len(items) > maxEntries {
		return CodeTooMany
	}

	track := newTracker()
	total := int64(endBlocks * block)
	big := false

	for _, item := range items {
		_, splits := splitPath(item.path)
		if !pathOK(item.path) || !splits {
			return CodeBadPath
		}

		err := track.add(item.path, item.leaf)
		if err != nil {
			return err
		}

		big = big || item.size > maxFile || total+block+padded(item.size) > maxFile
		if !big {
			total += block + padded(item.size)
		}
	}

	if big {
		return CodeBadSize
	}

	return nil
}

func emit(out io.Writer, files fs.FS, item entry) error {
	head := header(item.path, item.leaf, item.size)

	_, err := out.Write(head[:])
	if err != nil || item.leaf == dirKind {
		return err
	}

	file, err := files.Open(item.path)
	if err != nil {
		return err
	}

	return joined(send(out, file, item.size), file.Close())
}

func send(out io.Writer, file fs.File, size int64) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}

	if !info.Mode().IsRegular() {
		return CodeBadType
	}

	count, err := io.Copy(out, io.LimitReader(file, size+1))
	if err != nil {
		return err
	}

	if count != size {
		return CodeBadSize
	}

	_, err = out.Write(make([]byte, padded(size)-size))

	return err
}
