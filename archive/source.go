package archive

import (
	"bytes"
	"crypto/sha256"

	"github.com/rattlery/core/manifest"
)

const ManifestName = "rattlery.json"

type Source struct {
	Hash string
	Size int64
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
			_, _ = digest.Write(tar[off:end])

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
