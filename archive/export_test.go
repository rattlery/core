package archive

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	"github.com/rattlery/core/manifest"
)

// SliceSourceHash is SourceHash as it was when it walked the archive in memory.
func SliceSourceHash(tar []byte) (Source, error) {
	_, _, err := Validate(bytes.NewReader(tar), int64(len(tar)))
	if err != nil {
		return Source{}, err
	}

	var size int64

	digest := sha256.New()

	for off := 0; off+block <= len(tar); {
		blk := (*[block]byte)(tar[off : off+block])
		if *blk == [block]byte{} {
			break
		}

		ent, perr := parseHeader(blk)
		if perr != nil {
			return Source{}, perr
		}

		end := off + block + int(padded(ent.size))
		if ent.path != ManifestName || ent.leaf == dirKind {
			head := *blk
			if ent.leaf != dirKind {
				plain(&head)
			}

			_, _ = digest.Write(head[:])
			_, _ = digest.Write(tar[off+block : end])

			size += int64(end - off)
		}

		off = end
	}

	_, _ = digest.Write(make([]byte, endBlocks*block))

	var sum [sha256.Size]byte

	digest.Sum(sum[:0])

	return Source{Hash: manifest.FormatHash(sum), Size: size + endBlocks*block}, nil
}

func plain(blk *[block]byte) {
	copy(blk[offMode:], modeFile)

	for pos := offSum; pos < offSum+sumLen; pos++ {
		blk[pos] = ' '
	}

	copy(blk[offSum:], fmt.Sprintf("%06o", checksum(blk)))
	blk[offSum+sumDigits] = 0
}

func Block(path, leaf string, size int64) [block]byte {
	kinds := map[string]kind{"d": dirKind, "f": fileKind, "x": execKind}

	return header(path, kinds[leaf], size)
}

func FlushAll(names []string, work func(string) error) error { return atOnce(names, work) }

func MoveNew(oldPath, newPath string) error { return renameNew(oldPath, newPath) }

func MoveChecked(oldPath, newPath string) error { return renameChecked(oldPath, newPath) }

func CheckSizes(sizes ...int64) error {
	items := make([]entry, len(sizes))
	for i, size := range sizes {
		items[i] = entry{path: fmt.Sprintf("f%05d", i), size: size, leaf: fileKind}
	}

	return check(items)
}
