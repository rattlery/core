package translog

import (
	"bytes"
	"crypto/sha256"
	"maps"
	"strings"

	"github.com/rattlery/core/manifest"
)

//nolint:cyclop,varnamelen // flat checks, and the arguments are passed by value as the contract says
func walkHeads(f Fetcher, hash string, depth int, out map[string]Head) error {
	if depth == 1 && hash == emptyNodeHash() || depth >= 2 && hash == emptyBucketHash() {
		return nil
	}

	data, err := headFile(f, hash)
	if err != nil {
		return err
	}

	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")

	if depth < 2 || strings.HasPrefix(string(data), "sha256:") {
		if len(lines) != nodeChildren || depth >= sha256.Size {
			return badChain()
		}

		for _, child := range lines {
			err = walkHeads(
				f,
				child,
				depth+1,
				out,
			)
			if err != nil {
				return err
			}
		}

		return nil
	}

	rows, err := bucketRows(lines)
	if err != nil {
		return err
	}

	maps.Copy(out, rows)

	return nil
}

//nolint:gocritic // the contract passes it by value
func (w Witness) Resume(note, status []byte, start string) (WitnessState, error) {
	cpt, err := VerifyCheckpoint(note, w.Hub, w.Witnesses, w.Now)
	if err != nil {
		return WitnessState{}, err
	}

	state := WitnessState{
		Last:     cpt,
		Newest:   0,
		Time:     0,
		Times:    nil,
		Seal:     0,
		SealSize: 0,
		SealAt:   0,
		Advance:  0,
		Heads:    map[string]Head{},
		Status:   "",
		Openings: nil,
		Open:     false,
		Floor:    0,
	}

	for _, stamp := range cpt.Cosign {
		state.Newest = max(state.Newest, stamp)
	}

	reader := &bundles{reader: w.Files, cache: map[int64][][]byte{}, size: cpt.Size}

	err = w.window(&state, reader)
	if err != nil {
		return WitnessState{}, err
	}

	row, err := resumeRole(state, status, w.Parse)
	if err != nil {
		return WitnessState{}, err
	}

	err = walkHeads(w.Files, row.Heads, 0, state.Heads)
	if err != nil {
		return WitnessState{}, err
	}

	state.Status = manifest.Hash(status)

	err = w.takeOpening(&state, reader, start)
	if err != nil {
		return WitnessState{}, err
	}

	return state, nil
}

//nolint:cyclop,gocritic // one flat read of the window, and the state is changed in place
func (w Witness) window(state *WitnessState, reader *bundles) error {
	size := state.Last.Size
	low := max(0, size-maxScan-1)
	indexes := make([]int64, 0, size-low)
	raws := make([][]byte, 0, size-low)

	for index := low; index < size; index++ {
		data, err := reader.at(index)
		if err != nil {
			return err
		}

		indexes, raws = append(indexes, index), append(raws, data)
	}

	err := verifyLeaves(w.Files, state.Last, indexes, raws)
	if err != nil {
		return err
	}

	found := false

	for position, data := range raws {
		entry, parseErr := ParseEntry(data)
		if parseErr != nil || !bytes.Equal(entry.Encode(), data) {
			return CodeBadEntry
		}

		state.Times = append(state.Times, entry.time)
		state.Time = entry.time

		if entry.kind != kindSeal {
			continue
		}

		sealSize, _ := entry.Number(keySize)
		if !found || sealSize != state.SealSize {
			state.Advance = indexes[position]
		}

		found = true
		state.Seal = indexes[position]
		state.SealSize = sealSize
		state.SealAt, _ = entry.Number(keyAt)
	}

	if !found {
		return CodeSealFar
	}

	return nil
}

//nolint:cyclop,gocritic // flat checks; the state is changed in place
func (w Witness) takeOpening(state *WitnessState, reader *bundles, start string) error {
	if start == "" {
		return nil
	}

	size, err := startNoteSize(w, start)
	if err != nil {
		return err
	}

	if state.Last.Size <= size {
		return nil
	}

	var (
		indexes []int64
		raws    [][]byte
	)

	open := true

	for index := max(size-1, 0); index < state.Last.Size && (index <= size || open); index++ {
		data, readErr := reader.at(index)
		if readErr != nil {
			return readErr
		}

		indexes, raws = append(indexes, index), append(raws, data)

		if index > size {
			entry, parseErr := ParseEntry(data)
			open = parseErr == nil && (entry.kind == kindSeal || entry.carried != nil)
		}
	}

	err = verifyLeaves(w.Files, state.Last, indexes, raws)
	if err != nil {
		return err
	}

	if size > 0 {
		floor, parseErr := ParseEntry(raws[0])
		if parseErr != nil {
			return CodeBadEntry
		}

		state.Floor = floor.time
		raws = raws[1:]
	}

	entry, err := ParseEntry(raws[0])
	got, _ := entry.Number(keySize)

	if err != nil || entry.kind != kindSeal || got != size || entry.evidence != start {
		return badStart()
	}

	state.Openings = []int64{size}
	state.Open = open

	return nil
}

//nolint:gocritic // the contract passes it by value
func resumeRole(state WitnessState, status []byte, parse StatusParser) (StatusRole, error) {
	if parse == nil {
		return StatusRole{}, badStatus()
	}

	row, err := parse(status)
	if err != nil || row.Size != state.Last.Size || row.Root != state.Last.Root ||
		row.Cosigned != state.SealSize {
		return StatusRole{}, badStatus()
	}

	return row, nil
}
