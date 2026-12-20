package translog

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"

	"github.com/rattlery/core/manifest"
	"golang.org/x/mod/sumdb/tlog"
)

const (
	farFuture = int64(1) << 60
)

func badStart() error  { return CodeBadStart }
func badSeal() error   { return CodeBadSeal }
func badStatus() error { return CodeBadStatus }

type snapshot struct {
	heads    string
	cosigned int64
}

//nolint:govet // the field order is the contract
type stepper struct {
	w        Witness
	next     Checkpoint
	read     tlog.HashReaderFunc
	adapter  *tileAdapter
	bundles  *bundles
	state    WitnessState
	start    *Start
	startAt  int64
	hasSeal  bool
	times    map[int64]int64
	snaps    map[int64]snapshot
	savedLen int64
	saved    []int64
}

func (s *stepper) rootAt(size int64) ([32]byte, error) {
	got, err := tlog.TreeHash(size, s.read)
	if err != nil {
		return [32]byte{}, s.adapter.fault(err)
	}

	return [32]byte(got), nil
}

func (s *stepper) timeAt(index int64) (int64, error) {
	if at, ok := s.times[index]; ok {
		return at, nil
	}

	position := int64(len(s.saved)) - (s.savedLen - index)
	if index >= s.savedLen || position < 0 {
		return 0, badSeal()
	}

	return s.saved[position], nil
}

func hubStart(hub []KeyRange) *Start {
	for _, rng := range slices.Backward(hub) {
		if rng.Start != nil {
			return rng.Start
		}
	}

	return nil
}

func (s *stepper) startSize() (int64, error) {
	return startNoteSize(s.w, s.start.Note)
}

//nolint:gocritic // the contract passes it by value
func startNoteSize(witness Witness, note string) (int64, error) {
	digest, err := manifest.ParseHash(note)
	if err != nil {
		return 0, badStart()
	}

	data, err := witness.Files.File(Path(PathEvidence, hex.EncodeToString(digest[:])))
	if err != nil {
		return 0, fmt.Errorf("translog: start note: %w", err)
	}

	cp, err := VerifyCheckpoint(data, witness.Hub, witness.Witnesses, farFuture)
	if err != nil {
		return 0, badStart()
	}

	return cp.Size, nil
}

func (s *stepper) checkStart() error {
	size, err := s.startSize()
	if err != nil {
		return err
	}

	s.startAt = size

	if s.start.Until != -1 && s.start.Until < size {
		return badStart()
	}

	switch {
	case s.next.Size > size && s.savedLen < size:
		return badStart()
	case s.next.Size > size && s.savedLen == size:
		return s.checkOpeningSeal()
	case s.savedLen > size && !slices.Contains(s.state.Openings, size):
		return badStart()
	}

	return nil
}

func (s *stepper) checkOpeningSeal() error {
	data, err := s.bundles.at(s.startAt)
	if err != nil {
		return err
	}

	err = verifyLeaves(s.w.Files, s.next, []int64{s.startAt}, [][]byte{data})
	if err != nil {
		return err
	}

	entry, parseErr := ParseEntry(data)
	got, _ := entry.Number(keySize)

	if parseErr != nil || entry.kind != kindSeal || got != s.startAt ||
		entry.evidence != s.start.Note {
		return badStart()
	}

	return nil
}

//nolint:gocritic // the contract passes it by value
func (w Witness) Step(next Checkpoint, status [][]byte) (WitnessState, error) {
	saved := w.State.Last
	if saved.Size == 0 && saved.Root == ([32]byte{}) {
		saved.Root = emptyRoot()
	}

	if next.Size < saved.Size {
		return WitnessState{}, CodeRollback
	}

	if w.State.Newest > w.Now+WitnessSkew {
		return WitnessState{}, CodeClockBehind
	}

	read, adapter := hashReader(w.Files, next.Size, next.Root)
	step := &stepper{
		w:        w,
		next:     next,
		read:     read,
		adapter:  adapter,
		state:    w.State,
		start:    hubStart(w.Hub),
		startAt:  -1,
		bundles:  &bundles{reader: w.Files, cache: map[int64][][]byte{}, size: next.Size},
		hasSeal:  saved.Size > 0,
		times:    map[int64]int64{},
		snaps:    map[int64]snapshot{},
		savedLen: saved.Size,
		saved:    w.State.Times,
	}
	step.state.Last = saved
	step.state.Heads = maps.Clone(w.State.Heads)
	step.state.Openings = slices.Clone(w.State.Openings)
	step.state.Times = slices.Clone(w.State.Times)

	if step.state.Heads == nil {
		step.state.Heads = map[string]Head{}
	}

	if step.start != nil {
		err := step.checkStart()
		if err != nil {
			return WitnessState{}, err
		}
	}

	err := Extends(saved, next, w.Files)
	if err != nil {
		return WitnessState{}, err
	}

	return step.run(status)
}

func (s *stepper) run(status [][]byte) (WitnessState, error) {
	rows, rowsErr := s.rows(status)

	err := s.entries()
	if err != nil {
		return WitnessState{}, err
	}

	if rowsErr != nil {
		return WitnessState{}, rowsErr
	}

	err = s.checkRows(rows, status)
	if err != nil {
		return WitnessState{}, err
	}

	s.state.Last = s.next
	s.state.Status = manifest.Hash(status[len(status)-1])

	for _, stamp := range s.next.Cosign {
		s.state.Newest = max(s.state.Newest, stamp)
	}

	return s.state, nil
}

func (s *stepper) rows(status [][]byte) ([]StatusRole, error) {
	if len(status) == 0 || len(status) > maxStatus || s.w.Parse == nil {
		return nil, badStatus()
	}

	rows := make([]StatusRole, len(status))

	for position, data := range status {
		row, err := s.w.Parse(data)
		if err != nil {
			return nil, badStatus()
		}

		rows[position] = row
		s.snaps[row.Size] = snapshot{heads: "", cosigned: 0}
	}

	return rows, nil
}

func (s *stepper) snapshot(index int64) {
	if _, ok := s.snaps[index]; ok {
		s.snaps[index] = snapshot{
			heads:    HeadsRoot(maps.All(s.state.Heads)),
			cosigned: s.state.SealSize,
		}
	}
}

//nolint:cyclop // one flat check for each field of the format
func (s *stepper) checkRows(rows []StatusRole, raw [][]byte) error {
	previous, prev := int64(0), s.state.Status

	for position, row := range rows {
		if row.Prev != prev || row.Size <= previous || row.Size > s.next.Size ||
			row.Size < s.savedLen {
			return badStatus()
		}

		root, err := s.rootAt(row.Size)
		if err != nil {
			return err
		}

		snap := s.snaps[row.Size]
		if row.Root != root || row.Heads != snap.heads || row.Cosigned != snap.cosigned {
			return badStatus()
		}

		previous, prev = row.Size, manifest.Hash(raw[position])
	}

	if previous != s.next.Size {
		return badStatus()
	}

	return nil
}

func (s *stepper) entries() error {
	var (
		indexes []int64
		raws    [][]byte
	)

	for index := s.savedLen; index < s.next.Size; index++ {
		data, err := s.bundles.at(index)
		if err != nil {
			return err
		}

		indexes, raws = append(indexes, index), append(raws, data)
	}

	err := verifyLeaves(s.w.Files, s.next, indexes, raws)
	if err != nil {
		return err
	}

	for position, data := range raws {
		s.snapshot(indexes[position])

		err := s.entry(indexes[position], data)
		if err != nil {
			return err
		}
	}

	s.snapshot(s.next.Size)

	return nil
}

//nolint:cyclop // one flat check for each field of the format
func (s *stepper) entry(index int64, data []byte) error {
	entry, err := ParseEntry(data)
	if err != nil || !bytes.Equal(entry.Encode(), data) ||
		(entry.carried != nil && !entry.Carryable()) {
		return CodeBadEntry
	}

	if chain := entry.Chain(); chain != "" && entry.prev != s.state.Heads[chain].Hash {
		return CodeBadChain
	}

	if entry.time < s.state.Time {
		return CodeTimeFell
	}

	if entry.time > s.w.Now+WitnessSkew {
		return CodeTimeAhead
	}

	s.times[index] = entry.time

	if entry.kind == kindSeal {
		err = s.seal(index, entry)
		if err != nil {
			return err
		}
	}

	err = s.placement(index, entry)
	if err != nil {
		return err
	}

	s.record(index, entry)

	if index-s.state.Advance > maxScan {
		return CodeSealFar
	}

	return nil
}

//nolint:gocritic // the contract passes it by value
func (s *stepper) record(index int64, entry Entry) {
	s.state.Time = entry.time
	s.state.Times = append(s.state.Times, entry.time)

	if len(s.state.Times) > maxScan+1 {
		s.state.Times = s.state.Times[len(s.state.Times)-maxScan-1:]
	}

	if entry.kind == kindSeal {
		size, _ := entry.Number(keySize)
		if !s.hasSeal || size > s.state.SealSize {
			s.state.Advance = index
		}

		s.state.Seal = index
		s.state.SealSize = size
		s.state.SealAt, _ = entry.Number(keyAt)
		s.hasSeal = true
	}

	if chain := entry.Chain(); chain != "" {
		head := s.state.Heads[chain]
		s.state.Heads[chain] = Head{Length: head.Length + 1, Hash: entry.Hash()}
	}
}

//nolint:cyclop,gocritic // flat checks, and the entry is passed by value as the contract says
func (s *stepper) placement(index int64, entry Entry) error {
	size, _ := entry.Number(keySize)
	at, _ := entry.Number(keyAt)

	if index == 0 && (entry.kind != kindSeal || size != 0 || at != 0 || entry.evidence != "") {
		return badStart()
	}

	switch {
	case s.start != nil && index == s.startAt:
		if entry.kind != kindSeal || size != s.startAt || entry.evidence != s.start.Note {
			return badStart()
		}

		s.state.Open, s.state.Floor = true, s.state.Time
		s.state.Openings = append(s.state.Openings, s.startAt)
	case s.state.Open && entry.kind != kindSeal && entry.carried == nil:
		s.state.Open, s.state.Floor = false, 0
	default:
	}

	if entry.carried == nil {
		return nil
	}

	if !s.state.Open || *entry.carried < s.state.Floor || *entry.carried > entry.time {
		return badStart()
	}

	return nil
}

//nolint:gocritic // the contract passes it by value
func (s *stepper) seal(index int64, entry Entry) error {
	size, _ := entry.Number(keySize)
	//nolint:varnamelen // short name in a short scope
	at, _ := entry.Number(keyAt)

	if at > s.w.Now+WitnessSkew {
		return CodeTimeAhead
	}

	if size > index || index-size > maxScan || entry.time < at-WitnessSkew {
		return badSeal()
	}

	checks := []func(int64, int64, int64, Entry) (bool, error){s.evidenceOK, s.orderOK, s.boundsOK}
	for _, check := range checks {
		ok, err := check(index, size, at, entry)
		if err != nil {
			return err
		}

		if !ok {
			return badSeal()
		}
	}

	if entry.Text(keyHeads) != HeadsRoot(maps.All(s.state.Heads)) {
		return badSeal()
	}

	return nil
}

//nolint:cyclop,gocritic // flat checks, and the entry is passed by value as the contract says
func (s *stepper) evidenceOK(_, size, stamp int64, entry Entry) (bool, error) {
	evidence := entry.evidence
	if evidence == "" {
		return size == 0 && stamp == 0 && !s.hasSeal, nil
	}

	digest, err := manifest.ParseHash(evidence)
	if err != nil || s.w.Witnesses.Required < 1 {
		return false, nil //nolint:nilerr // a bad hash is a bad seal, not a fault
	}

	data, err := s.w.Files.File(Path(PathEvidence, hex.EncodeToString(digest[:])))
	if err != nil {
		return false, nil //nolint:nilerr // a note the hub does not serve is a bad seal
	}

	//nolint:varnamelen // short name in a short scope
	cp, err := VerifyCheckpoint(
		data,
		s.w.Hub,
		s.w.Witnesses,
		farFuture,
	)
	if err != nil || cp.Size != size || manifest.Hash(data) != evidence {
		return false, nil //nolint:nilerr // a note that fails is a bad seal
	}

	root, err := s.rootAt(size)
	if err != nil {
		return false, err
	}

	stamps := slices.Sorted(maps.Values(cp.Cosign))

	return cp.Root == root && stamps[s.w.Witnesses.Required-1] == stamp, nil
}

//nolint:gocritic,varnamelen // the contract passes it by value; short name in a short scope
func (s *stepper) orderOK(index, size, at int64, entry Entry) (bool, error) {
	before, hasBefore := entry.Number(keyBefore)
	if !s.hasSeal {
		return !hasBefore, nil
	}

	last := s.state
	ok := hasBefore && before == last.Seal && size >= last.SealSize && at >= last.SealAt

	return ok && (last.Seal != index-1 || size > last.SealSize), nil
}

//nolint:gocritic,varnamelen // the contract passes it by value; short name in a short scope
func (s *stepper) boundsOK(_, size, at int64, _ Entry) (bool, error) {
	if size == 0 {
		return true, nil
	}

	covered, err := s.timeAt(size - 1)

	return at >= covered, err
}
