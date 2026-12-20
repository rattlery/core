package verify

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"

	"github.com/rattlery/core/canon"
	"github.com/rattlery/core/manifest"
	"github.com/rattlery/core/translog"
)

const (
	nodeWidth = 256
	bucketMax = translog.MaxBucket
	pageWidth = translog.PageSize
)

type tiles struct{ source Source }

const (
	lengthPrefix = 2
	bucketFields = 3
)

func (t tiles) Tile(level, index int64, width int) ([]byte, error) {
	data, err := t.source.File(translog.Path(translog.PathTile,
		strconv.FormatInt(level, 10), strconv.FormatInt(index, 10), strconv.Itoa(width)))

	return data, through(err)
}

func (t tiles) Entries(index int64, width int) ([]byte, error) {
	data, err := t.source.File(translog.Path(translog.PathEntries,
		strconv.FormatInt(index, 10), strconv.Itoa(width)))

	return data, through(err)
}

func (t tiles) File(file string) ([]byte, error) {
	data, err := t.source.File(file)

	return data, through(err)
}

func splitBundle(data []byte) ([][]byte, bool) {
	var out [][]byte

	for len(data) > 0 {
		if len(data) < lengthPrefix {
			return nil, false
		}

		length := int(binary.BigEndian.Uint16(data))
		if len(data) < 2+length {
			return nil, false
		}

		out = append(out, data[2:2+length])
		data = data[2+length:]
	}

	return out, true
}

func entryAt(src tiles, check translog.Checkpoint, index int64) ([]byte, error) {
	if index < 0 || index >= check.Size {
		return nil, ErrNotFound
	}

	number := index / nodeWidth
	width := min(nodeWidth, check.Size-number*nodeWidth)

	data, err := src.Entries(number, int(width))
	if err != nil {
		return nil, err
	}

	list, ok := splitBundle(data)
	if !ok || int64(len(list)) != width {
		return nil, fail(CodeBadFile, "entry bundle")
	}

	raw := list[index%nodeWidth]

	err = translog.Prove(index, raw, check, src)
	if err != nil {
		return nil, through(err)
	}

	return raw, nil
}

func headFile(src tiles, hash string) ([]string, error) {
	digest, err := manifest.ParseHash(hash)
	if err != nil {
		return nil, translog.CodeBadChain
	}

	data, err := src.File(translog.Path(translog.PathHeads, hex.EncodeToString(digest[:])))
	if err != nil {
		return nil, err
	}

	if manifest.Hash(data) != hash {
		return nil, translog.CodeBadChain
	}

	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n"), nil
}

func emptyNode() string {
	lines := make([]string, nodeWidth)
	for index := range lines {
		lines[index] = manifest.Hash(nil)
	}

	return manifest.Hash([]byte(strings.Join(lines, "\n") + "\n"))
}

func lookupHead(src tiles, root, chain string) (translog.Head, bool, error) {
	digest := sha256.Sum256([]byte(chain))
	hash := root
	none := translog.Head{Length: 0, Hash: ""}

	for depth := range digest {
		if depth == 1 && hash == emptyNode() || depth >= 2 && hash == manifest.Hash(nil) {
			return none, false, nil
		}

		lines, err := headFile(src, hash)
		if err != nil {
			return none, false, err
		}

		if depth < 2 || strings.HasPrefix(lines[0], "sha256:") {
			if len(lines) != nodeWidth {
				return none, false, translog.CodeBadChain
			}

			hash = lines[digest[depth]]

			continue
		}

		return bucketHead(lines, chain)
	}

	return none, false, translog.CodeBadChain
}

func bucketHead(lines []string, chain string) (translog.Head, bool, error) {
	none := translog.Head{Length: 0, Hash: ""}

	if len(lines) > bucketMax {
		return none, false, translog.CodeBadChain
	}

	for _, line := range lines {
		parts := strings.Split(line, " ")
		if len(parts) != bucketFields {
			return none, false, translog.CodeBadChain
		}

		if parts[0] != chain {
			continue
		}

		length, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil {
			return none, false, translog.CodeBadChain
		}

		return translog.Head{Length: length, Hash: parts[2]}, true, nil
	}

	return none, false, nil
}

//nolint:cyclop // one ordered judgement
func pageEntries(data []byte, chain string) ([]translog.Entry, bool) {
	value, err := canon.Parse(data, canon.MaxInput)
	if err != nil {
		return nil, false
	}

	var out []translog.Entry

	for _, member := range value.Members {
		if member.Key == "chain" && member.Value.Text != chain {
			return nil, false
		}

		if member.Key != "entries" {
			continue
		}

		for _, item := range member.Value.Items {
			for _, field := range item.Members {
				if field.Key != "entry" {
					continue
				}

				raw, decodeErr := canon.DecodeBase64(field.Value.Text)
				if decodeErr != nil {
					return nil, false
				}

				entry, parseErr := translog.ParseEntry(raw)
				if parseErr != nil {
					return nil, false
				}

				out = append(out, entry)
			}
		}
	}

	return out, true
}

func entriesAbove(src tiles, chain string, length int64) ([]translog.Entry, error) {
	var out []translog.Entry

	for page := length / pageWidth; ; page++ {
		data, err := src.File(translog.Path(translog.PathChain, chain, strconv.FormatInt(page, 10)))
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return out, nil
			}

			return nil, err
		}

		list, ok := pageEntries(data, chain)
		if !ok {
			return nil, translog.CodeBadChain
		}

		for position, entry := range list {
			if page*pageWidth+int64(position) >= length {
				out = append(out, entry)
			}
		}

		if int64(len(list)) < pageWidth {
			return out, nil
		}
	}
}
