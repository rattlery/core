package translog

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/rattlery/core/canon"
	"github.com/rattlery/core/manifest"
	"golang.org/x/mod/sumdb/tlog"
)

const (
	bundleEntries = 256
	lengthPrefix  = 2
	pageKeys      = 4
)

func badChain() error { return CodeBadChain }

type bundles struct {
	reader TileReader
	cache  map[int64][][]byte
	size   int64
}

func (b *bundles) at(index int64) ([]byte, error) {
	number := index / bundleEntries

	list, ok := b.cache[number]
	if !ok {
		width := min(bundleEntries, b.size-number*bundleEntries)

		data, err := b.reader.Entries(number, int(width))
		if err != nil {
			return nil, fmt.Errorf("translog: bundle: %w", err)
		}

		list, err = splitBundle(
			data,
			int(width),
		)
		if err != nil {
			return nil, err
		}

		b.cache[number] = list
	}

	return list[index%bundleEntries], nil
}

func splitBundle(data []byte, count int) ([][]byte, error) {
	var out [][]byte

	for len(data) > 0 {
		if len(data) < lengthPrefix {
			return nil, badChain()
		}

		length := int(binary.BigEndian.Uint16(data))
		if len(data) < lengthPrefix+length || length > maxEntry {
			return nil, badChain()
		}

		out = append(out, data[lengthPrefix:lengthPrefix+length])
		data = data[lengthPrefix+length:]
	}

	if len(out) != count {
		return nil, badChain()
	}

	return out, nil
}

func verifyLeaves(
	tiles TileReader,
	//nolint:varnamelen // short name in a short scope
	c Checkpoint,
	indexes []int64,
	leaves [][]byte,
) error {
	if len(indexes) == 0 {
		return nil
	}

	stored := make([]int64, len(indexes))
	for position, index := range indexes {
		stored[position] = tlog.StoredHashIndex(0, index)
	}

	read, adapter := hashReader(tiles, c.Size, c.Root)

	hashes, err := read(stored)
	if err != nil {
		return adapter.fault(err)
	}

	for position, leaf := range leaves {
		if [32]byte(hashes[position]) != leafHash(leaf) {
			return badProof()
		}
	}

	return nil
}

func headFile(
	//nolint:varnamelen // short name in a short scope
	f Fetcher,
	hash string,
) ([]byte, error) {
	digest, err := manifest.ParseHash(hash)
	if err != nil {
		return nil, badChain()
	}

	data, err := f.File(Path(PathHeads, hex.EncodeToString(digest[:])))
	if err != nil {
		return nil, fmt.Errorf("translog: heads: %w", err)
	}

	if manifest.Hash(data) != hash {
		return nil, badChain()
	}

	return data, nil
}

//nolint:cyclop,varnamelen // flat checks, and the arguments are passed by value as the contract says
func lookupHead(f Fetcher, root, chain string) (Head, bool, error) {
	digest := sha256.Sum256([]byte(chain))
	hash := root

	for depth := 0; ; depth++ {
		if depth == 1 && hash == emptyNodeHash() || depth >= 2 && hash == emptyBucketHash() {
			//nolint:exhaustruct_v5 // the other fields stay zero
			return Head{}, false, nil
		}

		data, err := headFile(f, hash)
		if err != nil {
			return Head{}, false, err
		}

		lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")

		if depth < 2 || strings.HasPrefix(string(data), "sha256:") {
			if len(lines) != nodeChildren || depth >= len(digest) {
				return Head{}, false, badChain()
			}

			hash = lines[digest[depth]]

			continue
		}

		return bucketHead(lines, chain)
	}
}

func bucketHead(lines []string, chain string) (Head, bool, error) {
	rows, err := bucketRows(lines)
	if err != nil {
		return Head{}, false, err
	}

	found, has := rows[chain]

	return found, has, nil
}

func bucketRows(lines []string) (map[string]Head, error) {
	rows := map[string]Head{}
	last := ""

	if len(lines) > maxBucket {
		return nil, badChain()
	}

	for _, line := range lines {
		parts := strings.Split(line, " ")
		if len(parts) != tripleParts {
			return nil, badChain()
		}

		length, ok := decimal(parts[1])
		if !ok || !validHash(parts[2]) || parts[0] <= last {
			return nil, badChain()
		}

		last = parts[0]
		rows[parts[0]] = Head{Length: length, Hash: parts[2]}
	}

	return rows, nil
}

type pageEntry struct {
	entry  Entry
	index  int64
	sealed int64
	hint   bool
}

func readPages(f Fetcher, chain string, length int64) ([]pageEntry, error) {
	var out []pageEntry

	for page := int64(0); int64(len(out)) < length; page++ {
		data, err := f.File(Path(PathChain, chain, strconv.FormatInt(page, 10)))
		if err != nil {
			return nil, fmt.Errorf("translog: chain page: %w", err)
		}

		entries, err := parsePage(data, chain, page)
		if err != nil {
			return nil, err
		}

		if len(entries) == 0 {
			return nil, badChain()
		}

		out = append(out, entries...)
	}

	if int64(len(out)) > length {
		out = out[:length]
	}

	return out, nil
}

//nolint:cyclop // one flat check for each field of the format
func parsePage(data []byte, chain string, page int64) ([]pageEntry, error) {
	value, err := canon.Parse(data, wrapperLimit)
	if err != nil {
		return nil, badChain()
	}

	fields, ok := members(value)
	name, number, format, list := fields["chain"], fields["page"], fields[keyFormat], fields["entries"]

	if !ok || len(fields) != pageKeys || name.Text != chain || number.Kind != canon.Number ||
		//nolint:gosec // canon bounds every number to 2^53
		int64(
			number.Number,
		) != page || format.Kind != canon.Number || format.Number != 1 || list.Kind != canon.Array {
		return nil, badChain()
	}

	var out []pageEntry

	for _, item := range list.Items {
		row, valid := members(item)
		if !valid {
			return nil, badChain()
		}

		parsed, err := pageRow(row)
		if err != nil {
			return nil, err
		}

		out = append(out, parsed)
	}

	return out, nil
}

func pageRow(row map[string]canon.Value) (pageEntry, error) {
	raw, err := canon.DecodeBase64(row["entry"].Text)
	index, sealed, hasSealed := row["index"], row["sealed"], row["sealed"].Kind == canon.Number
	want := 2

	if hasSealed {
		want++
	}

	if err != nil || len(row) != want || row["entry"].Kind != canon.String ||
		index.Kind != canon.Number ||
		index.Number > maxSafe ||
		hasSealed && sealed.Number > maxSafe {
		return pageEntry{}, badChain()
	}

	entry, err := ParseEntry(raw)
	if err != nil {
		return pageEntry{}, badChain()
	}

	return pageEntry{
		entry: entry,
		index: int64(index.Number),
		//nolint:gosec // canon bounds every number to 2^53
		sealed: int64(sealed.Number),
		hint:   hasSealed,
	}, nil
}

func sealOf(raw []byte) (Entry, error) {
	entry, err := ParseEntry(raw)
	if err != nil || entry.kind != kindSeal {
		return Entry{}, badChain()
	}

	return entry, nil
}

func (c chainRead) sealAt(index int64, proved map[int64]Entry) (Entry, error) {
	if found, ok := proved[index]; ok {
		return found, nil
	}

	if index < 0 || index >= c.c.Size {
		return Entry{}, badChain()
	}

	raw, err := c.bundles.at(index)
	if err != nil {
		return Entry{}, err
	}

	err = verifyLeaves(c.f, c.c, []int64{index}, [][]byte{raw})
	if err != nil {
		return Entry{}, err
	}

	found, err := sealOf(raw)
	if err != nil {
		return Entry{}, err
	}

	proved[index] = found

	return found, nil
}

//nolint:gocritic // the row is read once
func (c chainRead) checkHint(row pageEntry, proved map[int64]Entry) error {
	if row.sealed <= row.index {
		return badChain()
	}

	covering, err := c.sealAt(row.sealed, proved)
	if err != nil {
		return err
	}

	if size, _ := covering.Number(keySize); size <= row.index {
		return badChain()
	}

	before, has := covering.Number(keyBefore)
	if !has {
		return nil
	}

	if before >= row.sealed {
		return badChain()
	}

	earlier, err := c.sealAt(before, proved)
	if err != nil {
		return err
	}

	if size, _ := earlier.Number(keySize); size > row.index {
		return badChain()
	}

	return nil
}

//nolint:gocritic // the type sits beside its methods
type chainRead struct {
	f       Fetcher
	c       Checkpoint
	bundles *bundles
}

func findSeal(
	//nolint:varnamelen // short name in a short scope
	c chainRead,
) (Entry, int64, error) {
	low := max(0, c.c.Size-1-maxScan)

	for index := c.c.Size - 1; index >= low; index-- {
		raw, err := c.bundles.at(index)
		if err != nil {
			return Entry{}, 0, err
		}

		//nolint:revive,noinlineerr // one flat check; the error is checked where it is made
		if entry, parseErr := ParseEntry(
			raw,
		); parseErr == nil &&
			entry.kind == kindSeal {
			err = Prove(
				index,
				raw,
				c.c,
				c.f,
			)
			if err != nil {
				return Entry{}, 0, err
			}

			return entry, index, nil
		}
	}

	return Entry{}, 0, CodeIndexStale
}

func VerifyChain(
	chain string,
	//nolint:varnamelen // short name in a short scope
	c Checkpoint,
	//nolint:varnamelen // short name in a short scope
	f Fetcher,
) ([]Entry, error) {
	if !validChain(chain) {
		return nil, badChain()
	}

	if c.Size == 0 {
		return nil, nil
	}

	reader := chainRead{
		f:       f,
		c:       c,
		bundles: &bundles{reader: f, cache: map[int64][][]byte{}, size: c.Size},
	}

	seal, sealIndex, err := findSeal(reader)
	if err != nil {
		return nil, err
	}

	head, has, err := lookupHead(f, seal.Text(keyHeads), chain)
	if err != nil {
		return nil, err
	}

	var out []Entry

	if has {
		out, err = reader.pages(
			chain,
			head,
			seal,
			sealIndex,
		)
		if err != nil {
			return nil, err
		}
	}

	return reader.extend(chain, out, sealIndex)
}

//nolint:cyclop,gocritic // flat checks, and the entry is passed by value as the contract says
func (c chainRead) pages(chain string, head Head, seal Entry, sealIndex int64) ([]Entry, error) {
	rows, err := readPages(c.f, chain, head.Length)
	if err != nil || int64(len(rows)) != head.Length {
		return nil, badChain()
	}

	proved := map[int64]Entry{sealIndex: seal}
	checked := newestHint(rows)
	out := make([]Entry, 0, len(rows))
	prev := ""

	//nolint:gocritic // the contract passes it by value or the error variable is shared
	for position, row := range rows {
		if row.entry.prev != prev || row.entry.Chain() != chain || row.index >= sealIndex ||
			position > 0 && row.index <= rows[position-1].index {
			return nil, badChain()
		}

		if position == checked {
			err = c.checkHint(row, proved)
			if err != nil {
				return nil, err
			}
		}

		prev = row.entry.Hash()
		out = append(out, row.entry)
	}

	if prev != head.Hash {
		return nil, badChain()
	}

	return out, nil
}

func (c chainRead) extend(chain string, out []Entry, sealIndex int64) ([]Entry, error) {
	var (
		indexes []int64
		raws    [][]byte
	)

	for index := sealIndex + 1; index < c.c.Size; index++ {
		raw, err := c.bundles.at(index)
		if err != nil {
			return nil, err
		}

		indexes, raws = append(indexes, index), append(raws, raw)
	}

	err := verifyLeaves(
		c.f,
		c.c,
		indexes,
		raws,
	)
	if err != nil {
		return nil, err
	}

	prev := ""
	if len(out) > 0 {
		prev = out[len(out)-1].Hash()
	}

	for _, raw := range raws {
		entry, err := ParseEntry(raw)
		if err != nil || !bytes.Equal(entry.Encode(), raw) {
			return nil, badChain()
		}

		if entry.Chain() == chain && entry.prev == prev {
			out = append(out, entry)
			prev = entry.Hash()
		}
	}

	return out, nil
}

func newestHint(rows []pageEntry) int {
	low := (len(rows) - 1) / PageSize * PageSize

	for position := len(rows) - 1; position >= low; position-- {
		if rows[position].hint {
			return position
		}
	}

	return -1
}
