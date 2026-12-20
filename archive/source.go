package archive

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	"github.com/rattlery/core/manifest"
)

const ManifestName = "rattlery.json"

type Source struct {
	Hash string
	Size int64
}

func plain(blk *[block]byte) {
	copy(blk[offMode:], modeFile)

	for pos := offSum; pos < offSum+sumLen; pos++ {
		blk[pos] = ' '
	}

	copy(blk[offSum:], fmt.Sprintf("%06o", checksum(blk)))
	blk[offSum+sumDigits] = 0
}

func SourceHash(tar []byte) (Source, error) {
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

	size += endBlocks * block

	var sum [sha256.Size]byte

	digest.Sum(sum[:0])

	return Source{Hash: manifest.FormatHash(sum), Size: size}, nil
}
