package archive

import "fmt"

func Block(path, leaf string, size int64) [block]byte {
	kinds := map[string]kind{"d": dirKind, "f": fileKind, "x": execKind}

	return header(path, kinds[leaf], size)
}

func MoveNew(oldPath, newPath string) error { return renameNew(oldPath, newPath) }

func MoveChecked(oldPath, newPath string) error { return renameChecked(oldPath, newPath) }

func CheckSizes(sizes ...int64) error {
	items := make([]entry, len(sizes))
	for i, size := range sizes {
		items[i] = entry{path: fmt.Sprintf("f%05d", i), size: size, leaf: fileKind}
	}

	return check(items)
}
