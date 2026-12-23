package archive

import (
	"bytes"
	"crypto/sha256"
	"hash"
	"io"

	"github.com/rattlery/core/manifest"
)

const ManifestName = "rattlery.json"

type Source struct {
	Hash string
	Size int64
}

func SourceHash(tar []byte) (Source, error) {
	return SourceHashFrom(bytes.NewReader(tar), int64(len(tar)))
}

func SourceHashFrom(r io.Reader, size int64) (Source, error) {
	snk := &source{digest: sha256.New(), size: endBlocks * block, pad: 0, skip: false}

	_, _, err := scan(r, size, snk)
	if err != nil {
		return Source{}, err
	}

	_, _ = snk.digest.Write(make([]byte, endBlocks*block))

	var sum [sha256.Size]byte

	snk.digest.Sum(sum[:0])

	return Source{Hash: manifest.FormatHash(sum), Size: snk.size}, nil
}

type source struct {
	digest hash.Hash
	size   int64
	pad    int64
	skip   bool
}

func (s *source) begin(ent entry) error {
	s.skip = ent.path == ManifestName && ent.leaf != dirKind
	if s.skip {
		return nil
	}

	leaf := ent.leaf
	if leaf == execKind {
		leaf = fileKind
	}

	head := header(ent.path, leaf, ent.size)
	s.pad = padded(ent.size) - ent.size
	s.size += block + padded(ent.size)

	return s.write(head[:])
}

func (s *source) write(p []byte) error {
	if !s.skip {
		_, _ = s.digest.Write(p)
	}

	return nil
}

func (s *source) end() error {
	var zero [block]byte

	return s.write(zero[:s.pad])
}
