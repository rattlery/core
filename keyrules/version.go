package keyrules

import (
	"slices"

	"github.com/rattlery/core/move"
)

// Version is what the log entry of a version says. An unsigned one has no KeyID.
type Version struct {
	KeyID string
	Index int64
	At    int64
}

type Verdict struct {
	// Removed is the removal that stops this version.
	Removed *Span
	// Waiting is a request for a new key that is not yet in force.
	Waiting *Request
	// Replaced is the last request that came into force.
	Replaced *Request
	// Ignored is the log numbers of changes that did not count.
	Ignored []int64
	// Required says the owner had keys, so the version needs a signature.
	Required bool
	// Unregistered says it is signed by a key the owner did not have then.
	Unregistered bool
	// Marked says its key was marked as compromised from a log number at or before it.
	Marked bool
	// Refuse says the owner has marked versions refused.
	Refuse bool
}

// History is an owner's key entries after one check of each, ready to judge any number of versions.
type History struct {
	latest  *State
	own     []entry
	ignored []int64
	now     int64
}

// entry is one key entry of the owner, and whether it counted.
type entry struct {
	change  Change
	counted bool
}

// Replay checks the owner's key entries, which are in log order.
func Replay(owner string, moved move.Line, changes []Change, now int64) *History {
	history := &History{latest: NewState(), own: nil, ignored: nil, now: now}

	for i := range changes {
		change := &changes[i]
		if Place(change.Owner, moved) != owner {
			history.ignored = append(history.ignored, change.Index)

			continue
		}

		counted := history.latest.Apply(change, now) == nil
		if !counted {
			history.ignored = append(history.ignored, change.Index)
		}

		history.own = append(history.own, entry{change: *change, counted: counted})
	}

	history.latest.Advance(now)

	return history
}

// Judge applies the entries to one version. It verifies nothing again.
func (h *History) Judge(version Version) Verdict {
	then := NewState()

	for i := range h.own {
		one := &h.own[i]
		if one.change.Index >= version.Index {
			continue
		}

		then.Advance(min(one.change.At, h.now))

		if one.counted {
			then.take(&one.change)
		}
	}

	then.Advance(min(version.At, h.now))

	var verdict Verdict

	verdict.Ignored = slices.Clone(h.ignored)
	verdict.Required = then.Locked()
	verdict.Waiting, verdict.Replaced = h.latest.Waiting, h.latest.Replaced
	verdict.Refuse = h.latest.Refuse

	if version.KeyID == "" {
		return verdict
	}

	if span, gone := then.RevokedFor(version.KeyID, version.Index, version.At); gone {
		verdict.Removed = &span
	} else if _, held := then.Keys[version.KeyID]; !held {
		verdict.Unregistered = verdict.Required
	}

	mark, marked := h.latest.Marks[version.KeyID]
	verdict.Marked = marked && version.Index >= mark.Since

	return verdict
}

// TellsKeyChange says whether to warn that the signing key changed. Warned is the log number of the
// request this machine last warned about, and knewOld says its saved list had an older key.
func TellsKeyChange(replaced *Request, warned int64, knewOld bool, now int64) bool {
	if replaced == nil || replaced.Index <= warned {
		return false
	}

	return knewOld || now-replaced.Due < NoticeAge
}
