package translog

import (
	"github.com/rattlery/core/hybrid"
	"github.com/rattlery/core/translog/note"
)

func badNote() error { return CodeBadNote }

func (r KeyRange) holds(size int64) bool {
	return r.From <= size && (r.To == 0 || size < r.To)
}

//nolint:gocritic // the contract passes it by value
func verifyHubLine(parsed note.Note, hub []KeyRange) bool {
	line := parsed.Lines[0]

	sig, ok := line.HubSignature()
	if !ok {
		return false
	}

	for _, rng := range hub {
		if rng.holds(parsed.Size) &&
			note.KeyHash(note.Origin, note.HubType, rng.Key) == line.Hash() &&
			hybrid.Verify(rng.Key, hybrid.ContextCheckpoint, parsed.Body, sig) == nil {
			return true
		}
	}

	return false
}

func VerifyHub(raw []byte, hub []KeyRange) (Checkpoint, error) {
	parsed, err := note.Parse(raw)
	if err != nil || !verifyHubLine(parsed, hub) {
		return Checkpoint{}, badNote()
	}

	return Checkpoint{Size: parsed.Size, Root: parsed.Root, Cosign: nil}, nil
}

//nolint:cyclop // one flat check for each field of the format
func VerifyCheckpoint(
	raw []byte,
	hub []KeyRange,
	witnesses Witnesses,
	now int64,
) (Checkpoint, error) {
	var none Checkpoint

	if witnesses.Required < 1 || witnesses.Required > len(witnesses.Keys) {
		return none, badNote()
	}

	parsed, err := note.Parse(raw)
	if err != nil || !verifyHubLine(parsed, hub) {
		return none, badNote()
	}

	hubKeys := make(map[string]bool, len(hub))
	for _, rng := range hub {
		hubKeys[rng.Key.ID()] = true
	}

	distinct := map[string]bool{}
	cosign := map[string]int64{}
	ahead := false

	for _, line := range parsed.Lines[1:] {
		rng, found := witnessRange(line, witnesses.Keys[line.Name], parsed.Size)
		if !found {
			continue
		}

		//nolint:varnamelen // short name in a short scope
		at, sig, ok := cosignatureParts(line)
		message := note.CosignatureMessage(parsed.Body, at)

		if !ok || hybrid.Verify(rng.Key, hybrid.ContextCosignature, message, sig) != nil {
			return none, badNote()
		}

		ahead = ahead || at > now+WitnessSkew

		if !hubKeys[rng.Key.ID()] && !distinct[rng.Key.ID()] {
			distinct[rng.Key.ID()] = true
			cosign[line.Name] = at
		}
	}

	if ahead {
		return none, CodeTimeAhead
	}

	if len(distinct) < witnesses.Required {
		return none, badNote()
	}

	return Checkpoint{Size: parsed.Size, Root: parsed.Root, Cosign: cosign}, nil
}

//nolint:gocritic // the results are positional by contract
func cosignatureParts(line note.Line) (int64, []byte, bool) {
	at, okTime := line.Time()
	sig, okSig := line.CosignatureSignature()

	return at, sig, okTime && okSig
}

func witnessRange(line note.Line, ranges []KeyRange, size int64) (KeyRange, bool) {
	for _, rng := range ranges {
		if rng.holds(size) &&
			note.KeyHash(line.Name, note.CosignatureType, rng.Key) == line.Hash() {
			return rng, true
		}
	}

	return KeyRange{Key: hybrid.PublicKey{}, From: 0, To: 0, Start: nil}, false
}
